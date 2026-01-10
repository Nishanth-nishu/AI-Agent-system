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

# JWT Public Key Cache
class PublicKeyCache:
    """Cache for Auth service's public key"""
    
    def __init__(self):
        self.public_key = None
        self.last_fetch = None
        self.refresh_interval = 3600  # 1 hour
    
    async def get_public_key(self):
        """Get public key, refresh if needed"""
        now = datetime.utcnow()
        
        if self.public_key is None or \
           (now - self.last_fetch).total_seconds() > self.refresh_interval:
            await self._fetch_public_key()
        
        return self.public_key
    
    async def _fetch_public_key(self):
        """Fetch public key from Auth service /jwks endpoint"""
        try:
            async with httpx.AsyncClient() as client:
                response = await client.get(
                    f'{AUTH_SERVICE_URL}/jwks',
                    timeout=5.0
                )
                response.raise_for_status()
                
                jwks = response.json()
                pem = jwks['keys'][0]['pem']
                
                # Load public key
                self.public_key = serialization.load_pem_public_key(
                    pem.encode('utf-8'),
                    backend=default_backend()
                )
                
                self.last_fetch = datetime.utcnow()
                logger.info("Public key fetched from Auth service")
                
        except Exception as e:
            logger.error(f"Failed to fetch public key: {e}")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Auth service unavailable"
            )

public_key_cache = PublicKeyCache()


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
    No calls to Auth service!
    """
    token = credentials.credentials
    
    try:
        with jwt_verification_duration.time():
            # Get public key
            public_key = await public_key_cache.get_public_key()
            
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
    """Health check with Auth service connectivity"""
    try:
        async with httpx.AsyncClient() as client:
            response = await client.get(
                f'{AUTH_SERVICE_URL}/health',
                timeout=2.0
            )
            auth_healthy = response.status_code == 200
        
        return {
            'status': 'healthy' if auth_healthy else 'degraded',
            'service': 'gateway',
            'version': '2.0.0',
            'auth_service': 'up' if auth_healthy else 'down',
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
    
    NOTE: Full implementation in Phase 2 with Task Service
    """
    data = await request.json()
    
    if 'repo_url' not in data:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="repo_url is required"
        )
    
    logger.info(f"Analysis submitted by {user.email}: {data['repo_url']}")
    
    gateway_requests.labels(
        method='POST',
        endpoint='submit_analysis',
        status='success'
    ).inc()
    
    return {
        'message': 'Analysis task created',
        'task_id': 'placeholder-task-id',
        'status': 'pending',
        'submitted_by': user.email,
        'note': 'Full implementation in Phase 2'
    }


@app.get('/api/v1/analysis/{task_id}')
async def get_analysis_status(
    task_id: str,
    user: UserInfo = Depends(get_current_user)
):
    """
    Get analysis task status
    
    Protected: Requires valid JWT
    """
    return {
        'task_id': task_id,
        'status': 'pending',
        'progress': 0,
        'note': 'Full implementation in Phase 2'
    }


@app.get('/api/v1/analysis/{task_id}/report')
async def get_analysis_report(
    task_id: str,
    user: UserInfo = Depends(get_current_user)
):
    """
    Download analysis report
    
    Protected: Requires valid JWT
    """
    return {
        'task_id': task_id,
        'message': 'Report endpoint - Implementation in Phase 2'
    }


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
    logger.info("Gateway v2.0 starting up")
    logger.info(f"Auth Service URL: {AUTH_SERVICE_URL}")
    logger.info(f"JWT Algorithm: {JWT_ALGORITHM}")
    logger.info(f"Redis URL: {REDIS_URL}")
    
    # Fetch public key on startup
    try:
        await public_key_cache.get_public_key()
        logger.info("Public key loaded successfully")
    except Exception as e:
        logger.error(f"Failed to load public key on startup: {e}")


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
