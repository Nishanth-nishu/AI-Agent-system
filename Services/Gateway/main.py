"""
API Gateway Service - Entry point for all client requests

This service provides:
- JWT authentication validation
- Rate limiting per user/IP
- Request routing to backend services
- WebSocket support for real-time updates
- Prometheus metrics collection
"""

import os
import jwt
import json
import asyncio
from flask import Flask, request, jsonify, Response
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST
import requests
from functools import wraps
import logging
from datetime import datetime

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Initialize Flask app
app = Flask(__name__)

# Configuration
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'dev-secret-change-in-production')
AUTH_SERVICE_URL = os.getenv('AUTH_SERVICE_URL', 'http://localhost:5000')
MAX_REQUESTS_PER_MINUTE = int(os.getenv('MAX_REQUESTS_PER_MINUTE', '60'))

# Initialize rate limiter
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=[f"{MAX_REQUESTS_PER_MINUTE} per minute"],
    storage_uri="memory://"  # Use Redis in production: redis://redis:6379
)

# Prometheus Metrics
gateway_requests = Counter(
    'gateway_requests_total',
    'Total number of requests to gateway',
    ['method', 'endpoint', 'status']
)
request_duration = Histogram(
    'gateway_request_duration_seconds',
    'Request duration in seconds',
    ['endpoint']
)
active_connections = Gauge(
    'gateway_active_connections',
    'Number of active connections'
)
auth_validation_duration = Histogram(
    'gateway_auth_validation_duration_seconds',
    'Auth service validation duration'
)
rate_limit_exceeded = Counter(
    'gateway_rate_limit_exceeded_total',
    'Number of rate limit exceeded events',
    ['endpoint']
)


# Middleware for authentication
def require_auth(f):
    """Decorator to require valid JWT token"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        auth_header = request.headers.get('Authorization')
        
        if not auth_header:
            gateway_requests.labels(
                method=request.method,
                endpoint=request.endpoint,
                status='unauthorized'
            ).inc()
            return jsonify({'error': 'Missing authorization header'}), 401
        
        try:
            # Validate token with auth service
            with auth_validation_duration.time():
                response = requests.post(
                    f'{AUTH_SERVICE_URL}/validate',
                    headers={'Authorization': auth_header},
                    timeout=5
                )
            
            if response.status_code != 200:
                gateway_requests.labels(
                    method=request.method,
                    endpoint=request.endpoint,
                    status='unauthorized'
                ).inc()
                return jsonify({'error': 'Invalid or expired token'}), 401
            
            # Attach user info to request
            request.user_info = response.json()
            return f(*args, **kwargs)
            
        except requests.exceptions.RequestException as e:
            logger.error(f"Auth service unreachable: {str(e)}")
            gateway_requests.labels(
                method=request.method,
                endpoint=request.endpoint,
                status='error'
            ).inc()
            return jsonify({'error': 'Authentication service unavailable'}), 503
            
    return decorated_function


def require_admin(f):
    """Decorator to require admin role"""
    @wraps(f)
    @require_auth
    def decorated_function(*args, **kwargs):
        if not request.user_info.get('admin', False):
            gateway_requests.labels(
                method=request.method,
                endpoint=request.endpoint,
                status='forbidden'
            ).inc()
            return jsonify({'error': 'Admin access required'}), 403
        return f(*args, **kwargs)
    return decorated_function


# Health and Monitoring Endpoints
@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    try:
        # Check auth service connectivity
        response = requests.get(f'{AUTH_SERVICE_URL}/health', timeout=2)
        auth_healthy = response.status_code == 200
        
        status = {
            'status': 'healthy' if auth_healthy else 'degraded',
            'service': 'gateway',
            'auth_service': 'up' if auth_healthy else 'down',
            'timestamp': datetime.utcnow().isoformat()
        }
        
        return jsonify(status), 200 if auth_healthy else 503
        
    except Exception as e:
        logger.error(f"Health check failed: {str(e)}")
        return jsonify({
            'status': 'unhealthy',
            'error': str(e)
        }), 503


@app.route('/ready', methods=['GET'])
def readiness_check():
    """Readiness check endpoint"""
    return jsonify({'status': 'ready'}), 200


@app.route('/metrics', methods=['GET'])
def metrics():
    """Prometheus metrics endpoint"""
    return Response(generate_latest(), mimetype=CONTENT_TYPE_LATEST)


# Authentication Endpoints (Proxy to Auth Service)
@app.route('/api/v1/auth/register', methods=['POST'])
@limiter.limit("5 per minute")  # Stricter limit for registration
@request_duration.labels(endpoint='register').time()
def register():
    """
    Proxy registration request to auth service
    
    Request Body:
        {
            "email": "user@example.com",
            "password": "secure_password",
            "role": "user"
        }
    """
    try:
        response = requests.post(
            f'{AUTH_SERVICE_URL}/register',
            json=request.get_json(),
            timeout=10
        )
        
        gateway_requests.labels(
            method='POST',
            endpoint='register',
            status=response.status_code
        ).inc()
        
        return jsonify(response.json()), response.status_code
        
    except requests.exceptions.RequestException as e:
        logger.error(f"Registration proxy error: {str(e)}")
        gateway_requests.labels(
            method='POST',
            endpoint='register',
            status='error'
        ).inc()
        return jsonify({'error': 'Service unavailable'}), 503


@app.route('/api/v1/auth/login', methods=['POST'])
@limiter.limit("10 per minute")  # Prevent brute force
@request_duration.labels(endpoint='login').time()
def login():
    """
    Proxy login request to auth service
    
    Request Body:
        {
            "email": "user@example.com",
            "password": "secure_password"
        }
    
    Returns JWT token on success
    """
    try:
        # Support both JSON and Basic Auth
        if request.authorization:
            auth = (request.authorization.username, request.authorization.password)
            response = requests.post(
                f'{AUTH_SERVICE_URL}/login',
                auth=auth,
                timeout=10
            )
        else:
            response = requests.post(
                f'{AUTH_SERVICE_URL}/login',
                json=request.get_json(),
                timeout=10
            )
        
        gateway_requests.labels(
            method='POST',
            endpoint='login',
            status=response.status_code
        ).inc()
        
        return jsonify(response.json()), response.status_code
        
    except requests.exceptions.RequestException as e:
        logger.error(f"Login proxy error: {str(e)}")
        gateway_requests.labels(
            method='POST',
            endpoint='login',
            status='error'
        ).inc()
        return jsonify({'error': 'Service unavailable'}), 503


# Analysis Task Endpoints (Will integrate with Task Service in Phase 2)
@app.route('/api/v1/analysis/submit', methods=['POST'])
@require_auth
@limiter.limit("20 per hour")  # Limit analysis submissions
@request_duration.labels(endpoint='submit_analysis').time()
def submit_analysis():
    """
    Submit code for analysis
    
    This endpoint will be fully implemented in Phase 2 when we add:
    - Task Service integration
    - RabbitMQ message publishing
    - File upload handling
    
    For now, returns a placeholder response
    """
    try:
        data = request.get_json()
        
        if not data or 'repo_url' not in data:
            gateway_requests.labels(
                method='POST',
                endpoint='submit_analysis',
                status='invalid_input'
            ).inc()
            return jsonify({'error': 'repo_url is required'}), 400
        
        # Placeholder response (will be replaced in Phase 2)
        task_id = "placeholder-task-id"
        
        logger.info(f"Analysis submitted by {request.user_info['email']}: {data['repo_url']}")
        
        gateway_requests.labels(
            method='POST',
            endpoint='submit_analysis',
            status='success'
        ).inc()
        
        return jsonify({
            'message': 'Analysis task created',
            'task_id': task_id,
            'status': 'pending',
            'note': 'Full implementation coming in Phase 2'
        }), 202
        
    except Exception as e:
        logger.error(f"Submit analysis error: {str(e)}")
        gateway_requests.labels(
            method='POST',
            endpoint='submit_analysis',
            status='error'
        ).inc()
        return jsonify({'error': 'Internal server error'}), 500


@app.route('/api/v1/analysis/<task_id>', methods=['GET'])
@require_auth
@request_duration.labels(endpoint='get_analysis').time()
def get_analysis(task_id):
    """
    Get analysis task status
    
    Placeholder for Phase 2 implementation
    """
    gateway_requests.labels(
        method='GET',
        endpoint='get_analysis',
        status='success'
    ).inc()
    
    return jsonify({
        'task_id': task_id,
        'status': 'pending',
        'progress': 0,
        'note': 'Full implementation coming in Phase 2'
    }), 200


@app.route('/api/v1/analysis/<task_id>/report', methods=['GET'])
@require_auth
@request_duration.labels(endpoint='get_report').time()
def get_report(task_id):
    """
    Download analysis report
    
    Placeholder for Phase 2 implementation
    """
    gateway_requests.labels(
        method='GET',
        endpoint='get_report',
        status='success'
    ).inc()
    
    return jsonify({
        'task_id': task_id,
        'message': 'Report endpoint - Implementation coming in Phase 2'
    }), 200


# Admin Endpoints
@app.route('/api/v1/admin/stats', methods=['GET'])
@require_admin
@request_duration.labels(endpoint='admin_stats').time()
def admin_stats():
    """Get system statistics (admin only)"""
    try:
        # Placeholder stats (will be real metrics in production)
        stats = {
            'total_users': 0,
            'active_tasks': 0,
            'completed_tasks': 0,
            'system_health': 'healthy'
        }
        
        gateway_requests.labels(
            method='GET',
            endpoint='admin_stats',
            status='success'
        ).inc()
        
        return jsonify(stats), 200
        
    except Exception as e:
        logger.error(f"Admin stats error: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


# Error Handlers
@app.errorhandler(404)
def not_found(e):
    gateway_requests.labels(
        method=request.method,
        endpoint='not_found',
        status='404'
    ).inc()
    return jsonify({'error': 'Endpoint not found'}), 404


@app.errorhandler(500)
def internal_error(e):
    logger.error(f"Internal error: {str(e)}")
    gateway_requests.labels(
        method=request.method,
        endpoint=request.endpoint,
        status='500'
    ).inc()
    return jsonify({'error': 'Internal server error'}), 500


@app.errorhandler(429)
def ratelimit_handler(e):
    logger.warning(f"Rate limit exceeded: {get_remote_address()}")
    rate_limit_exceeded.labels(endpoint=request.endpoint).inc()
    return jsonify({
        'error': 'Rate limit exceeded',
        'message': str(e.description)
    }), 429


# Request/Response Logging
@app.before_request
def before_request():
    """Log incoming requests"""
    active_connections.inc()
    logger.info(f"{request.method} {request.path} from {get_remote_address()}")


@app.after_request
def after_request(response):
    """Log outgoing responses"""
    active_connections.dec()
    logger.info(f"{request.method} {request.path} -> {response.status_code}")
    return response


if __name__ == '__main__':
    port = int(os.getenv('PORT', 8080))
    logger.info(f"Starting API Gateway on port {port}")
    app.run(host='0.0.0.0', port=port, debug=os.getenv('DEBUG', 'False').lower() == 'true')