"""
Auth Service v2.0 - RS256 JWT with Alembic migrations

FIXES APPLIED:
- RS256 asymmetric JWT (private key only here)
- No /validate endpoint (stateless design)
- Database credentials in secrets only
- Alembic for migrations
- Rate limiting on auth endpoints
- Proper JWT claims (iss, aud, sub)
"""

import os
import bcrypt
from datetime import datetime, timedelta
from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from prometheus_client import Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend
import jwt
import logging

# Logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Flask app
app = Flask(__name__)

# Database configuration (credentials from secrets)
DB_HOST = os.getenv('DATABASE_HOST', 'localhost')
DB_PORT = os.getenv('DATABASE_PORT', '5432')
DB_NAME = os.getenv('DATABASE_NAME', 'auth_db')
DB_USER = os.getenv('DATABASE_USER', 'auth_user')
DB_PASSWORD = os.getenv('DATABASE_PASSWORD')  # From secret only!

if not DB_PASSWORD:
    raise ValueError("DATABASE_PASSWORD must be set via secret")

app.config['SQLALCHEMY_DATABASE_URI'] = (
    f'postgresql://{DB_USER}:{DB_PASSWORD}@{DB_HOST}:{DB_PORT}/{DB_NAME}'
)
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# JWT Configuration - RS256
ISSUER = 'auth.ai-agents'
AUDIENCE = 'ai-agents'
TOKEN_EXPIRY_HOURS = int(os.getenv('TOKEN_EXPIRY_HOURS', '24'))

# Initialize database
db = SQLAlchemy(app)

# Rate limiting with Redis
REDIS_URL = os.getenv('REDIS_URL', 'redis://localhost:6379')
# Rate limiting with Redis - FAIL OPEN on Redis errors
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    storage_uri=REDIS_URL,
    default_limits=["100 per hour"],
    # CRITICAL: Fail open if Redis is unavailable
    storage_options={
        "socket_connect_timeout": 1,
        "socket_timeout": 1
    },
    # Log errors but don't block requests
    swallow_errors=True  # Fail open, not closed!
)

# Prometheus Metrics
login_requests = Counter(
    'auth_login_requests_total',
    'Total login requests',
    ['status']
)
register_requests = Counter(
    'auth_register_requests_total',
    'Total register requests',
    ['status']
)
token_generation = Histogram(
    'auth_token_generation_seconds',
    'Time to generate JWT token'
)
request_duration = Histogram(
    'auth_request_duration_seconds',
    'Request duration',
    ['endpoint']
)


# Database Model
class User(db.Model):
    """User model"""
    __tablename__ = 'users'
    
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), default='user', nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    last_login = db.Column(db.DateTime)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    
    def to_dict(self):
        return {
            'id': self.id,
            'email': self.email,
            'role': self.role,
            'created_at': self.created_at.isoformat(),
            'is_active': self.is_active
        }


# RSA Key Management
class KeyManager:
    """Manages RSA keypair for JWT signing - Loads from K8s Secret"""
    
    def __init__(self):
        self.private_key = None
        self.public_key = None
        self.kid = 'auth-key-1'  # Key ID for rotation support
        self._load_keys()
    
    def _load_keys(self):
        """Load keys from Kubernetes Secret mount"""
        private_key_path = os.getenv('PRIVATE_KEY_PATH', '/etc/jwt-keys/jwt-private.pem')
        public_key_path = os.getenv('PUBLIC_KEY_PATH', '/etc/jwt-keys/jwt-public.pem')
        
        try:
            # Load private key
            with open(private_key_path, 'rb') as f:
                self.private_key = serialization.load_pem_private_key(
                    f.read(),
                    password=None,
                    backend=default_backend()
                )
            
            # Load public key
            with open(public_key_path, 'rb') as f:
                self.public_key = serialization.load_pem_public_key(
                    f.read(),
                    backend=default_backend()
                )
            
            logger.info(f"✅ Loaded RSA keypair from Kubernetes Secret (kid: {self.kid})")
            
        except FileNotFoundError as e:
            logger.error(f"❌ JWT keys not found: {e}")
            logger.error("Did you run: python generate_jwt_keys.py --namespace ai-agents ?")
            raise RuntimeError(
                "JWT keys not found. Generate keys with: "
                "python generate_jwt_keys.py --namespace ai-agents"
            )
    
    def get_private_key_pem(self):
        """Get private key as PEM string"""
        return self.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ).decode('utf-8')
    
    def get_public_key_pem(self):
        """Get public key as PEM string"""
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode('utf-8')


# Initialize key manager
key_manager = KeyManager()


# Helper Functions
def hash_password(password: str) -> str:
    """Hash password with bcrypt"""
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt(rounds=12)).decode('utf-8')


def verify_password(password: str, password_hash: str) -> bool:
    """Verify password against hash"""
    return bcrypt.checkpw(password.encode('utf-8'), password_hash.encode('utf-8'))


def create_jwt_token(user_id: int, email: str, role: str) -> str:
    """
    Create RS256 JWT token with proper claims and kid header
    
    Standard claims:
    - iss: issuer
    - aud: audience
    - sub: subject (user_id)
    - iat: issued at
    - exp: expiration
    - nbf: not before
    
    Custom claims:
    - email: user email
    - role: user role
    
    Header includes:
    - kid: key ID for rotation support
    """
    now = datetime.utcnow()
    
    payload = {
        # Standard claims
        'iss': ISSUER,
        'aud': AUDIENCE,
        'sub': str(user_id),
        'iat': now,
        'nbf': now,
        'exp': now + timedelta(hours=TOKEN_EXPIRY_HOURS),
        
        # Custom claims
        'email': email,
        'role': role
    }
    
    # Include kid in header for key rotation support
    headers = {
        'kid': key_manager.kid
    }
    
    with token_generation.time():
        token = jwt.encode(
            payload,
            key_manager.private_key,
            algorithm='RS256',
            headers=headers
        )
    
    return token


def validate_email(email: str) -> bool:
    """Basic email validation"""
    return '@' in email and '.' in email.split('@')[1] and len(email) <= 120


# API Endpoints
@app.route('/health', methods=['GET'])
@limiter.exempt
def health_check():
    """Health check with database connectivity test"""
    try:
        db.session.execute(db.text('SELECT 1'))
        return jsonify({
            'status': 'healthy',
            'service': 'auth',
            'version': '2.0'
        }), 200
    except Exception as e:
        logger.error(f"Health check failed: {e}")
        return jsonify({'status': 'unhealthy', 'error': str(e)}), 503


@app.route('/ready', methods=['GET'])
@limiter.exempt
def readiness_check():
    """Readiness check"""
    return jsonify({'status': 'ready'}), 200


@app.route('/metrics', methods=['GET'])
def metrics():
    """Prometheus metrics"""
    return generate_latest(), 200, {'Content-Type': CONTENT_TYPE_LATEST}


@app.route('/jwks', methods=['GET'])
def get_jwks():
    """
    JSON Web Key Set (JWKS) endpoint
    
    Returns public key in standard JWKS format with:
    - kid: Key ID for rotation support
    - kty: Key type (RSA)
    - use: Key usage (sig for signing)
    - alg: Algorithm (RS256)
    - n: RSA modulus (base64url)
    - e: RSA exponent (base64url)
    
    Gateway fetches this to verify JWT tokens locally
    Cache-Control header allows 1-hour caching
    """
    import base64
    
    # Get RSA public numbers
    public_numbers = key_manager.public_key.public_numbers()
    
    # Convert to base64url (RFC 7515)
    def int_to_base64url(num):
        """Convert integer to base64url string"""
        num_bytes = num.to_bytes((num.bit_length() + 7) // 8, byteorder='big')
        return base64.urlsafe_b64encode(num_bytes).decode('utf-8').rstrip('=')
    
    jwks = {
        'keys': [{
            'kty': 'RSA',
            'use': 'sig',
            'alg': 'RS256',
            'kid': key_manager.kid,
            'n': int_to_base64url(public_numbers.n),
            'e': int_to_base64url(public_numbers.e),
            # Also include PEM for easy import
            'pem': key_manager.get_public_key_pem()
        }]
    }
    
    response = jsonify(jwks)
    # Allow caching for 1 hour
    response.headers['Cache-Control'] = 'public, max-age=3600'
    return response, 200


@app.route('/register', methods=['POST'])
@limiter.limit("5 per minute")
@request_duration.labels(endpoint='register').time()
def register():
    """
    Register new user
    
    Request:
        {
            "email": "user@example.com",
            "password": "SecurePass123!",
            "role": "user"  // optional
        }
    """
    try:
        data = request.get_json()
        
        # Validation
        if not data or 'email' not in data or 'password' not in data:
            register_requests.labels(status='invalid_input').inc()
            return jsonify({'error': 'Email and password required'}), 400
        
        email = data['email'].lower().strip()
        password = data['password']
        role = data.get('role', 'user')
        
        # Validate email
        if not validate_email(email):
            register_requests.labels(status='invalid_email').inc()
            return jsonify({'error': 'Invalid email format'}), 400
        
        # Validate password strength
        if len(password) < 8:
            register_requests.labels(status='weak_password').inc()
            return jsonify({'error': 'Password must be at least 8 characters'}), 400
        
        # Validate role
        if role not in ['user', 'admin']:
            register_requests.labels(status='invalid_role').inc()
            return jsonify({'error': 'Invalid role'}), 400
        
        # Check if user exists
        if User.query.filter_by(email=email).first():
            register_requests.labels(status='already_exists').inc()
            return jsonify({'error': 'User already exists'}), 409
        
        # Create user
        new_user = User(
            email=email,
            password_hash=hash_password(password),
            role=role
        )
        
        db.session.add(new_user)
        db.session.commit()
        
        logger.info(f"User registered: {email}")
        register_requests.labels(status='success').inc()
        
        return jsonify({
            'message': 'User created successfully',
            'user': new_user.to_dict()
        }), 201
        
    except Exception as e:
        db.session.rollback()
        logger.error(f"Registration error: {e}")
        register_requests.labels(status='error').inc()
        return jsonify({'error': 'Internal server error'}), 500


@app.route('/login', methods=['POST'])
@limiter.limit("10 per minute")
@request_duration.labels(endpoint='login').time()
def login():
    """
    Authenticate user and return RS256 JWT token
    
    Request:
        {
            "email": "user@example.com",
            "password": "SecurePass123!"
        }
    
    OR Basic Auth header
    """
    try:
        # Support JSON or Basic Auth
        if request.authorization:
            email = request.authorization.username
            password = request.authorization.password
        else:
            data = request.get_json()
            if not data or 'email' not in data or 'password' not in data:
                login_requests.labels(status='missing_credentials').inc()
                return jsonify({'error': 'Email and password required'}), 400
            
            email = data['email'].lower().strip()
            password = data['password']
        
        # Find user
        user = User.query.filter_by(email=email).first()
        
        if not user or not verify_password(password, user.password_hash):
            logger.warning(f"Failed login attempt: {email}")
            login_requests.labels(status='invalid_credentials').inc()
            return jsonify({'error': 'Invalid credentials'}), 401
        
        # Check if active
        if not user.is_active:
            login_requests.labels(status='inactive_account').inc()
            return jsonify({'error': 'Account inactive'}), 403
        
        # Update last login
        user.last_login = datetime.utcnow()
        db.session.commit()
        
        # Generate RS256 JWT token
        token = create_jwt_token(user.id, user.email, user.role)
        
        logger.info(f"User logged in: {email}")
        login_requests.labels(status='success').inc()
        
        return jsonify({
            'token': token,
            'token_type': 'Bearer',
            'expires_in': TOKEN_EXPIRY_HOURS * 3600,
            'user': user.to_dict()
        }), 200
        
    except Exception as e:
        logger.error(f"Login error: {e}")
        login_requests.labels(status='error').inc()
        return jsonify({'error': 'Internal server error'}), 500


if __name__ == '__main__':
    # Note: In production, use gunicorn or uwsgi
    port = int(os.getenv('PORT', 5000))
    logger.info(f"Starting Auth Service v2.0 on port {port}")
    logger.info(f"JWT Algorithm: RS256, Issuer: {ISSUER}, Audience: {AUDIENCE}")
    app.run(host='0.0.0.0', port=port, debug=False)