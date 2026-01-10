"""
Task Service - Job Management and Orchestration

Responsibilities:
- Create and manage analysis tasks
- Store task metadata in PostgreSQL
- Upload code to MinIO (S3-compatible storage)
- Publish task events to RabbitMQ
- Track task progress and results
- WebSocket notifications for real-time updates

Technology Stack:
- FastAPI (async)
- PostgreSQL + SQLAlchemy
- MinIO (S3)
- RabbitMQ (pika)
- Prometheus metrics
"""

import os
import uuid
import asyncio
from datetime import datetime
from typing import Optional, List
from enum import Enum

from fastapi import FastAPI, HTTPException, status, Depends, UploadFile, File, Form
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, HttpUrl, Field
from sqlalchemy import create_engine, Column, String, Integer, DateTime, Text, Enum as SQLEnum
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session
from sqlalchemy.dialects.postgresql import UUID
from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST
import pika
import json
from minio import Minio
from minio.error import S3Error
import logging
import tempfile
import zipfile
import io

# Logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# FastAPI app
app = FastAPI(
    title="AI Agent Task Service",
    version="1.0.0",
    description="Task management and orchestration service"
)

# Configuration
DATABASE_URL = os.getenv(
    'DATABASE_URL',
    'postgresql://task_user:task_password@localhost:5432/tasks_db'
)
RABBITMQ_HOST = os.getenv('RABBITMQ_HOST', 'localhost')
RABBITMQ_PORT = int(os.getenv('RABBITMQ_PORT', '5672'))
RABBITMQ_USER = os.getenv('RABBITMQ_USER', 'guest')
RABBITMQ_PASSWORD = os.getenv('RABBITMQ_PASSWORD', 'guest')

MINIO_ENDPOINT = os.getenv('MINIO_ENDPOINT', 'localhost:9000')
MINIO_ACCESS_KEY = os.getenv('MINIO_ACCESS_KEY', 'minioadmin')
MINIO_SECRET_KEY = os.getenv('MINIO_SECRET_KEY', 'minioadmin')
MINIO_BUCKET = os.getenv('MINIO_BUCKET', 'code-repos')

# Database Setup
engine = create_engine(DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# Prometheus Metrics
task_requests = Counter(
    'task_requests_total',
    'Total task requests',
    ['operation', 'status']
)
task_processing_time = Histogram(
    'task_processing_seconds',
    'Task processing time',
    ['operation']
)
active_tasks = Gauge(
    'active_tasks',
    'Number of active tasks',
    ['status']
)

# Enums
class TaskStatus(str, Enum):
    PENDING = "pending"
    QUEUED = "queued"
    PROCESSING = "processing"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"

class RepoType(str, Enum):
    GITHUB = "github"
    GITLAB = "gitlab"
    BITBUCKET = "bitbucket"
    ZIP_UPLOAD = "zip_upload"

# Database Models
class Task(Base):
    """Task model for analysis jobs"""
    __tablename__ = 'tasks'
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_email = Column(String(120), nullable=False, index=True)
    repo_url = Column(String(500), nullable=True)
    repo_type = Column(SQLEnum(RepoType), nullable=False)
    status = Column(SQLEnum(TaskStatus), default=TaskStatus.PENDING, nullable=False, index=True)
    progress = Column(Integer, default=0)
    
    # Storage
    storage_path = Column(String(500), nullable=True)  # MinIO path
    
    # Results
    result_summary = Column(Text, nullable=True)
    error_message = Column(Text, nullable=True)
    
    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    
    def to_dict(self):
        return {
            'id': str(self.id),
            'user_email': self.user_email,
            'repo_url': self.repo_url,
            'repo_type': self.repo_type.value,
            'status': self.status.value,
            'progress': self.progress,
            'storage_path': self.storage_path,
            'created_at': self.created_at.isoformat(),
            'started_at': self.started_at.isoformat() if self.started_at else None,
            'completed_at': self.completed_at.isoformat() if self.completed_at else None
        }

# Create tables
Base.metadata.create_all(bind=engine)

# Dependency: Get DB Session
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# MinIO Client
def get_minio_client():
    """Get MinIO client"""
    return Minio(
        MINIO_ENDPOINT,
        access_key=MINIO_ACCESS_KEY,
        secret_key=MINIO_SECRET_KEY,
        secure=False  # Set to True in production with TLS
    )

# RabbitMQ Connection
def get_rabbitmq_connection():
    """Get RabbitMQ connection"""
    credentials = pika.PlainCredentials(RABBITMQ_USER, RABBITMQ_PASSWORD)
    parameters = pika.ConnectionParameters(
        host=RABBITMQ_HOST,
        port=RABBITMQ_PORT,
        credentials=credentials,
        heartbeat=600,
        blocked_connection_timeout=300
    )
    return pika.BlockingConnection(parameters)

# Pydantic Models
class TaskCreate(BaseModel):
    repo_url: Optional[HttpUrl] = None
    repo_type: RepoType = RepoType.GITHUB

class TaskResponse(BaseModel):
    id: str
    user_email: str
    repo_url: Optional[str]
    repo_type: str
    status: str
    progress: int
    created_at: str
    started_at: Optional[str]
    completed_at: Optional[str]

# Health Endpoints
@app.get('/health')
async def health_check():
    """Health check"""
    try:
        # Check database
        db = SessionLocal()
        db.execute("SELECT 1")
        db.close()
        
        # Check MinIO
        minio = get_minio_client()
        if not minio.bucket_exists(MINIO_BUCKET):
            minio.make_bucket(MINIO_BUCKET)
        
        return {
            'status': 'healthy',
            'service': 'task-service',
            'version': '1.0.0',
            'database': 'up',
            'storage': 'up'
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
    from fastapi import Response
    return Response(
        content=generate_latest(),
        media_type='text/plain; charset=utf-8'
    )

# Task Endpoints
@app.post('/api/v1/tasks', response_model=TaskResponse, status_code=201)
async def create_task(
    user_email: str = Form(...),
    repo_url: Optional[str] = Form(None),
    repo_type: str = Form("github"),
    file: Optional[UploadFile] = File(None),
    db: Session = Depends(get_db)
):
    """
    Create new analysis task
    
    Supports:
    - GitHub/GitLab URL
    - Direct ZIP upload
    """
    try:
        task_id = uuid.uuid4()
        storage_path = None
        
        # Validate input
        if repo_type == "zip_upload":
            if not file:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="File required for zip_upload"
                )
            
            # Upload to MinIO
            minio = get_minio_client()
            
            # Ensure bucket exists
            if not minio.bucket_exists(MINIO_BUCKET):
                minio.make_bucket(MINIO_BUCKET)
            
            # Read file content
            content = await file.read()
            content_stream = io.BytesIO(content)
            
            # Upload to MinIO
            object_name = f"repos/{task_id}/{file.filename}"
            minio.put_object(
                MINIO_BUCKET,
                object_name,
                content_stream,
                length=len(content),
                content_type='application/zip'
            )
            
            storage_path = f"s3://{MINIO_BUCKET}/{object_name}"
            logger.info(f"Uploaded file to MinIO: {storage_path}")
            
        else:
            if not repo_url:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="repo_url required for git repositories"
                )
        
        # Create task
        task = Task(
            id=task_id,
            user_email=user_email,
            repo_url=repo_url,
            repo_type=RepoType(repo_type),
            status=TaskStatus.PENDING,
            storage_path=storage_path
        )
        
        db.add(task)
        db.commit()
        db.refresh(task)
        
        # Publish to RabbitMQ
        try:
            connection = get_rabbitmq_connection()
            channel = connection.channel()
            
            # Declare exchange
            channel.exchange_declare(
                exchange='task.exchange',
                exchange_type='topic',
                durable=True
            )
            
            # Publish message
            message = {
                'task_id': str(task.id),
                'user_email': task.user_email,
                'repo_url': task.repo_url,
                'repo_type': task.repo_type.value,
                'storage_path': task.storage_path,
                'created_at': task.created_at.isoformat()
            }
            
            channel.basic_publish(
                exchange='task.exchange',
                routing_key='task.created',
                body=json.dumps(message),
                properties=pika.BasicProperties(
                    delivery_mode=2,  # Persistent
                    content_type='application/json'
                )
            )
            
            connection.close()
            logger.info(f"Published task {task.id} to RabbitMQ")
            
            # Update task status
            task.status = TaskStatus.QUEUED
            db.commit()
            
        except Exception as e:
            logger.error(f"Failed to publish to RabbitMQ: {e}")
            task.status = TaskStatus.FAILED
            task.error_message = f"Failed to queue task: {str(e)}"
            db.commit()
        
        task_requests.labels(operation='create', status='success').inc()
        active_tasks.labels(status=task.status.value).inc()
        
        return TaskResponse(**task.to_dict())
        
    except Exception as e:
        logger.error(f"Task creation error: {e}")
        task_requests.labels(operation='create', status='error').inc()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(e)
        )

@app.get('/api/v1/tasks/{task_id}', response_model=TaskResponse)
async def get_task(task_id: str, db: Session = Depends(get_db)):
    """Get task by ID"""
    try:
        task = db.query(Task).filter(Task.id == uuid.UUID(task_id)).first()
        
        if not task:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Task not found"
            )
        
        return TaskResponse(**task.to_dict())
        
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid task ID format"
        )

@app.get('/api/v1/tasks', response_model=List[TaskResponse])
async def list_tasks(
    user_email: Optional[str] = None,
    status: Optional[TaskStatus] = None,
    limit: int = 50,
    offset: int = 0,
    db: Session = Depends(get_db)
):
    """List tasks with optional filters"""
    query = db.query(Task)
    
    if user_email:
        query = query.filter(Task.user_email == user_email)
    
    if status:
        query = query.filter(Task.status == status)
    
    tasks = query.order_by(Task.created_at.desc()).limit(limit).offset(offset).all()
    
    return [TaskResponse(**task.to_dict()) for task in tasks]

@app.delete('/api/v1/tasks/{task_id}')
async def cancel_task(task_id: str, db: Session = Depends(get_db)):
    """Cancel a task"""
    try:
        task = db.query(Task).filter(Task.id == uuid.UUID(task_id)).first()
        
        if not task:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Task not found"
            )
        
        if task.status in [TaskStatus.COMPLETED, TaskStatus.FAILED]:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot cancel completed or failed task"
            )
        
        task.status = TaskStatus.CANCELLED
        task.completed_at = datetime.utcnow()
        db.commit()
        
        active_tasks.labels(status=TaskStatus.CANCELLED.value).inc()
        
        return {'message': 'Task cancelled successfully'}
        
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid task ID format"
        )

# Startup Event
@app.on_event("startup")
async def startup_event():
    """Initialize on startup"""
    logger.info("Task Service starting up")
    
    # Ensure MinIO bucket exists
    try:
        minio = get_minio_client()
        if not minio.bucket_exists(MINIO_BUCKET):
            minio.make_bucket(MINIO_BUCKET)
            logger.info(f"Created MinIO bucket: {MINIO_BUCKET}")
    except Exception as e:
        logger.error(f"Failed to create MinIO bucket: {e}")
    
    # Test RabbitMQ connection
    try:
        connection = get_rabbitmq_connection()
        connection.close()
        logger.info("RabbitMQ connection successful")
    except Exception as e:
        logger.error(f"RabbitMQ connection failed: {e}")

if __name__ == '__main__':
    import uvicorn
    port = int(os.getenv('PORT', 8081))
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=port,
        log_level="info"
    )