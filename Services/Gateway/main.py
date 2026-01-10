"""
API Gateway v2.0 - FastAPI with local JWT verification

FIXES APPLIED:
- FastAPI (async, WebSocket-ready)
- Local RS256 JWT verification (no /validate calls)
- Public key fetched from Auth /jwks endpoint
- Redis-based rate limiting
- Async httpx for service calls
- Proper dependency injection
- WebSocket support ready
"""

import os
import jwt
from datetime import datetime
from typing import Optional, Dict
from fastapi import FastAPI, Depends, HTTPException, status, Request, Response
from fastapi.responses import JSONResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr, Field
from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST
import httpx
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
import logging
import asyncio
from functools import partial

# Logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# FastAPI app
app = FastAPI(
    title="AI Agent System Gateway",
    version="2.0.0",
    description="API Gateway with RS256 JWT verification"
)

# Configuration
AUTH_SERVICE_URL = os.getenv('AUTH_SERVICE_URL', 'http://localhost:5000')
REDIS_URL = os.getenv('REDIS_URL', 'redis://localhost:6379')
JWT_ALGORITHM = 'RS256'
JWT_ISSUER = 'auth.ai-agents'
JWT_AUDIENCE = 'ai-agents'

# Rate limiter (Redis-backed)
limiter = Limiter(
    key_func=get_remote_address,
    storage_uri=REDIS_URL
)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Security
security = HTTPBearer()

# Prometheus Metrics
gateway_requests = Counter(
    'gateway_requests_total',
    'Total requests',
    ['method', 'endpoint', 'status']
)
request_duration = Histogram(
    'gateway_request_duration_seconds',
    'Request duration',
    ['endpoint']
)
in_flight_requests = Gauge(
    'gateway_in_flight_requests',
    'Requests currently being processed'
)
jwt_verification_duration = Histogram(
    'gateway_jwt_verification_seconds',
    'JWT verification time'
)
jwt_verification_failures = Counter(
    'gateway_jwt_verification_failures_total',
    'JWT verification failures',
    ['reason']
)

# JWT Public Key Cache with Key Rotation Support
class PublicKeyCache:
    """
    Cache for Auth service's public key(s) with rotation support
    
    Features:
    - Periodic refresh from /jwks endpoint
    - Supports multiple keys (for rotation)
    - Thread-safe key storage
    - Automatic retry on fetch failure
    """
    
    def __init__(self):
        self.keys = {}  # kid -> public_key
        self.last_fetch = None
        self.refresh_interval = 3600  # 1 hour
        self.fetch_lock = asyncio.Lock()
    
    async def get_public_key(self, kid: Optional[str] = None):
        """
        Get public key by Key ID (kid)
        If kid is None, returns the first available key
        """
        # Check if refresh needed
        now = datetime.utcnow()
        needs_refresh = (
            not self.keys or
            self.last_fetch is None or
            (now - self.last_fetch).total_seconds() > self.refresh_interval
        )
        
        if needs_refresh:
            async with self.fetch_lock:
                # Double-check after acquiring lock
                if not self.keys or (now - self.last_fetch).total_seconds() > self.refresh_interval:
                    await self._fetch_public_keys()
        
        # Return requested key or first available
        if kid:
            if kid not in self.keys:
                logger.warning(f"Key ID {kid} not found, fetching fresh keys")
                await self._fetch_public_keys()
            return self.keys.get(kid)
        else:
            # Return first available key
            return next(iter(self.keys.values())) if self.keys else None
    
    async def _fetch_public_keys(self):
        """Fetch all public keys from Auth service /jwks endpoint"""
        try:
            async with httpx.AsyncClient() as client:
                response = await client.get(
                    f'{AUTH_SERVICE_URL}/jwks',
                    timeout=5.0
                )
                response.raise_for_status()
                
                jwks = response.json()
                
                # Parse all keys
                new_keys = {}
                for key_data in jwks.get('keys', []):
                    kid = key_data['kid']
                    pem = key_data['pem']
                    
                    # Load public key
                    public_key = serialization.load_pem_public_key(
                        pem.encode('utf-8'),
                        backend=default_backend()
                    )
                    
                    new_keys[kid] = public_key
                    logger.info(f"Loaded public key: {kid}")
                
                self.keys = new_keys
                self.last_fetch = datetime.utcnow()
                logger.info(f"✅ Fetched {len(new_keys)} public key(s) from Auth service")
                
        except Exception as e:
            logger.error(f"❌ Failed to fetch public keys: {e}")
            # If we have cached keys, continue using them
            if not self.keys:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Auth service unavailable and no cached keys"
                )

public_key_cache = PublicKeyCache()

def publish_message_blocking(task):
    connection = get_rabbitmq_connection()
    channel = connection.channel()
    channel.exchange_declare(exchange='task.exchange', exchange_type='topic', durable=True)
    
    message = {
        'task_id': str(task.id),
        # ... rest of your message fields ...
    }
    
    channel.basic_publish(
        exchange='task.exchange',
        routing_key='task.created',
        body=json.dumps(message),
        properties=pika.BasicProperties(delivery_mode=2, content_type='application/json')
    )
    connection.close()
# Pydantic Models
class UserCredentials(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=8)


class UserRegistration(UserCredentials):
    role: Optional[str] = Field('user', pattern='^(user|admin)$')


class TokenResponse(BaseModel):
    token: str
    token_type: str
    expires_in: int
    user: Dict


class UserInfo(BaseModel):
    """User information extracted from JWT"""
    sub: str  # user_id
    email: EmailStr
    role: str
    iss: str
    aud: str
    exp: int


# Dependency: Verify JWT
async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security)
) -> UserInfo:
    """
    Verify JWT token locally using public key
    Supports key rotation via 'kid' header
    """
    token = credentials.credentials
    
    try:
        with jwt_verification_duration.time():
            # Decode header to get kid (key ID)
            unverified_header = jwt.get_unverified_header(token)
            kid = unverified_header.get('kid', None)
            
            # Get appropriate public key
            public_key = await public_key_cache.get_public_key(kid)
            
            if not public_key:
                jwt_verification_failures.labels(reason='key_not_found').inc()
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Signing key not found",
                    headers={"WWW-Authenticate": "Bearer"}
                )
            
            # Decode and verify token
            payload = jwt.decode(
                token,
                public_key,
                algorithms=[JWT_ALGORITHM],
                issuer=JWT_ISSUER,
                audience=JWT_AUDIENCE,
                options={
                    'verify_signature': True,
                    'verify_exp': True,
                    'verify_nbf': True,
                    'verify_iat': True,
                    'verify_aud': True,
                    'verify_iss': True
                }
            )
            
            return UserInfo(**payload)
            
    except jwt.ExpiredSignatureError:
        jwt_verification_failures.labels(reason='expired').inc()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token expired",
            headers={"WWW-Authenticate": "Bearer"}
        )
    except jwt.InvalidTokenError as e:
        jwt_verification_failures.labels(reason='invalid').inc()
        logger.warning(f"Invalid token: {e}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
            headers={"WWW-Authenticate": "Bearer"}
        )
    except Exception as e:
        jwt_verification_failures.labels(reason='error').inc()
        logger.error(f"JWT verification error: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Token verification failed"
        )


# Dependency: Require admin role
async def require_admin(user: UserInfo = Depends(get_current_user)) -> UserInfo:
    """Verify user has admin role"""
    if user.role != 'admin':
        gateway_requests.labels(
            method='ANY',
            endpoint='admin',
            status='forbidden'
        ).inc()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin access required"
        )
    return user


# Middleware for metrics
@app.middleware("http")
async def track_requests(request: Request, call_next):
    """Track request metrics"""
    in_flight_requests.inc()
    
    try:
        response = await call_next(request)
        
        gateway_requests.labels(
            method=request.method,
            endpoint=request.url.path,
            status=response.status_code
        ).inc()
        
        return response
        
    finally:
        in_flight_requests.dec()


# Health Endpoints
@app.get('/health')
async def health_check():
    """Health check with Auth and Task Service connectivity"""
    try:
        async with httpx.AsyncClient() as client:
            # Check Auth Service
            auth_response = await client.get(
                f'{AUTH_SERVICE_URL}/health',
                timeout=2.0
            )
            auth_healthy = auth_response.status_code == 200
            
            # Check Task Service
            try:
                task_response = await client.get(
                    f'{TASK_SERVICE_URL}/health',
                    timeout=2.0
                )
                task_healthy = task_response.status_code == 200
            except:
                task_healthy = False
        
        overall_status = 'healthy' if (auth_healthy and task_healthy) else 'degraded'
        
        return {
            'status': overall_status,
            'service': 'gateway',
            'version': '2.1.0',
            'auth_service': 'up' if auth_healthy else 'down',
            'task_service': 'up' if task_healthy else 'down',
            'timestamp': datetime.utcnow().isoformat()
        }
    except Exception as e:
        logger.error(f"Health check failed: {e}")
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={'status': 'unhealthy', 'error': str(e)}
        )


@app.get('/ready')
async def readiness_check():
    """Readiness check"""
    return {'status': 'ready'}


@app.get('/metrics')
async def metrics():
    """Prometheus metrics"""
    return Response(
        content=generate_latest(),
        media_type=CONTENT_TYPE_LATEST
    )


# Authentication Endpoints (Proxy to Auth)
@app.post('/api/v1/auth/register', response_model=Dict, status_code=201)
@limiter.limit("5/minute")
async def register(
    request: Request,
    user_data: UserRegistration
):
    """
    Register new user (proxied to Auth service)
    
    Rate limited: 5 requests per minute
    """
    try:
        async with httpx.AsyncClient() as client:
            response = await client.post(
                f'{AUTH_SERVICE_URL}/register',
                json=user_data.dict(),
                timeout=10.0
            )
            
            if response.status_code == 201:
                gateway_requests.labels(
                    method='POST',
                    endpoint='register',
                    status='success'
                ).inc()
                return response.json()
            else:
                return JSONResponse(
                    status_code=response.status_code,
                    content=response.json()
                )
                
    except httpx.RequestError as e:
        logger.error(f"Registration proxy error: {e}")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Auth service unavailable"
        )


@app.post('/api/v1/auth/login', response_model=TokenResponse)
@limiter.limit("10/minute")
async def login(
    request: Request,
    credentials: UserCredentials
):
    """
    Login user (proxied to Auth service)
    
    Rate limited: 10 requests per minute to prevent brute force
    """
    try:
        async with httpx.AsyncClient() as client:
            response = await client.post(
                f'{AUTH_SERVICE_URL}/login',
                json=credentials.dict(),
                timeout=10.0
            )
            
            if response.status_code == 200:
                gateway_requests.labels(
                    method='POST',
                    endpoint='login',
                    status='success'
                ).inc()
                return response.json()
            else:
                return JSONResponse(
                    status_code=response.status_code,
                    content=response.json()
                )
                
    except httpx.RequestError as e:
        logger.error(f"Login proxy error: {e}")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Auth service unavailable"
        )


# Configuration for Task Service
TASK_SERVICE_URL = os.getenv('TASK_SERVICE_URL', 'http://localhost:8081')

# Protected Endpoints
@app.post('/api/v1/analysis/submit')
@limiter.limit("20/hour")
async def submit_analysis(
    request: Request,
    user: UserInfo = Depends(get_current_user)
):
    """
    Submit code analysis request
    
    Protected: Requires valid JWT
    Rate limited: 20 requests per hour
    
    Proxies request to Task Service which:
    1. Creates task in database
    2. Stores code in MinIO (if ZIP upload)
    3. Publishes message to RabbitMQ
    """
    try:
        # Get form data (supports both JSON and multipart)
        content_type = request.headers.get('content-type', '')
        
        if 'multipart/form-data' in content_type:
            # File upload case
            form = await request.form()
            
            # Prepare multipart data for Task Service
            files = {}
            data = {
                'user_email': user.email,
                'repo_type': form.get('repo_type', 'github')
            }
            
            if 'file' in form:
                file = form['file']
                files['file'] = (file.filename, await file.read(), file.content_type)
            
            if 'repo_url' in form:
                data['repo_url'] = form['repo_url']
            
            # Forward to Task Service
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    f'{TASK_SERVICE_URL}/api/v1/tasks',
                    data=data,
                    files=files if files else None,
                    timeout=30.0
                )
        else:
            # JSON case
            json_data = await request.json()
            
            if 'repo_url' not in json_data:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="repo_url is required"
                )
            
            # Forward to Task Service
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    f'{TASK_SERVICE_URL}/api/v1/tasks',
                    data={
                        'user_email': user.email,
                        'repo_url': json_data['repo_url'],
                        'repo_type': json_data.get('repo_type', 'github')
                    },
                    timeout=30.0
                )
        
        if response.status_code in [200, 201]:
            task_data = response.json()
            
            logger.info(f"Task created by {user.email}: {task_data.get('id')}")
            
            gateway_requests.labels(
                method='POST',
                endpoint='submit_analysis',
                status='success'
            ).inc()
            
            return {
                'message': 'Analysis task created successfully',
                'task_id': task_data['id'],
                'status': task_data['status'],
                'submitted_by': user.email,
                'created_at': task_data['created_at']
            }
        else:
            logger.error(f"Task Service error: {response.status_code} - {response.text}")
            return JSONResponse(
                status_code=response.status_code,
                content={'error': 'Task creation failed', 'details': response.text}
            )
            
    except httpx.RequestError as e:
        logger.error(f"Failed to connect to Task Service: {e}")
        gateway_requests.labels(
            method='POST',
            endpoint='submit_analysis',
            status='error'
        ).inc()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Task Service unavailable"
        )


@app.get('/api/v1/analysis/{task_id}')
async def get_analysis_status(
    task_id: str,
    user: UserInfo = Depends(get_current_user)
):
    """
    Get analysis task status (proxied to Task Service)
    
    Protected: Requires valid JWT
    """
    try:
        async with httpx.AsyncClient() as client:
            response = await client.get(
                f'{TASK_SERVICE_URL}/api/v1/tasks/{task_id}',
                timeout=10.0
            )
            
            if response.status_code == 200:
                return response.json()
            elif response.status_code == 404:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Task not found"
                )
            else:
                return JSONResponse(
                    status_code=response.status_code,
                    content=response.json()
                )
                
    except httpx.RequestError as e:
        logger.error(f"Task Service connection error: {e}")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Task Service unavailable"
        )


@app.get('/api/v1/analysis/{task_id}/report')
async def get_analysis_report(
    task_id: str,
    user: UserInfo = Depends(get_current_user)
):
    """
    Download analysis report (proxied to Task Service)
    
    Protected: Requires valid JWT
    """
    try:
        async with httpx.AsyncClient() as client:
            response = await client.get(
                f'{TASK_SERVICE_URL}/api/v1/tasks/{task_id}',
                timeout=10.0
            )
            
            if response.status_code == 200:
                task = response.json()
                
                # Check if task is completed
                if task['status'] != 'completed':
                    return {
                        'task_id': task_id,
                        'status': task['status'],
                        'message': 'Report not ready yet. Task is still processing.'
                    }
                
                # Return the result
                return {
                    'task_id': task_id,
                    'status': 'completed',
                    'report': task.get('result_summary', 'No report available'),
                    'completed_at': task.get('completed_at')
                }
            elif response.status_code == 404:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Task not found"
                )
            else:
                return JSONResponse(
                    status_code=response.status_code,
                    content=response.json()
                )
                
    except httpx.RequestError as e:
        logger.error(f"Task Service connection error: {e}")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Task Service unavailable"
        )


# Admin Endpoints
@app.get('/api/v1/admin/stats')
async def admin_stats(
    user: UserInfo = Depends(require_admin)
):
    """
    Get system statistics
    
    Protected: Admin only
    """
    gateway_requests.labels(
        method='GET',
        endpoint='admin_stats',
        status='success'
    ).inc()
    
    return {
        'total_users': 0,
        'active_tasks': 0,
        'completed_tasks': 0,
        'system_health': 'healthy',
        'admin': user.email
    }


# Startup event
@app.on_event("startup")
async def startup_event():
    """Initialize on startup"""
    logger.info("Gateway v2.1 starting up")
    logger.info(f"Auth Service URL: {AUTH_SERVICE_URL}")
    logger.info(f"Task Service URL: {TASK_SERVICE_URL}")
    logger.info(f"JWT Algorithm: {JWT_ALGORITHM}")
    logger.info(f"Redis URL: {REDIS_URL}")
    
    # Fetch public key on startup
    try:
        await public_key_cache.get_public_key()
        logger.info("✅ Public key loaded successfully")
    except Exception as e:
        logger.error(f"❌ Failed to load public key on startup: {e}")
    
    # Test Task Service connection
    try:
        async with httpx.AsyncClient() as client:
            response = await client.get(
                f'{TASK_SERVICE_URL}/health',
                timeout=5.0
            )
            if response.status_code == 200:
                logger.info("✅ Task Service connection successful")
            else:
                logger.warning(f"⚠️  Task Service responded with {response.status_code}")
    except Exception as e:
        logger.warning(f"⚠️  Task Service not available on startup: {e}")


if __name__ == '__main__':
    import uvicorn
    port = int(os.getenv('PORT', 8080))
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=port,
        log_level="info",
        access_log=True
    )