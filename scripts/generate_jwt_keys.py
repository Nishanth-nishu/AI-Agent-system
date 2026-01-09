#!/usr/bin/env python3
"""
JWT RSA Key Pair Generator

Generates RS256 keypair and stores in Kubernetes Secret
Run this ONCE before deploying Auth service

Usage:
    python generate_jwt_keys.py --namespace ai-agents
"""

import argparse
import base64
import subprocess
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend


def generate_rsa_keypair():
    """Generate RSA-2048 keypair for JWT signing"""
    print("🔑 Generating RSA-2048 keypair...")
    
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    
    public_key = private_key.public_key()
    
    # Serialize private key
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode('utf-8')
    
    # Serialize public key
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode('utf-8')
    
    print("✅ Keypair generated successfully")
    return private_pem, public_pem


def create_kubernetes_secret(namespace, private_pem, public_pem):
    """Create Kubernetes secret with JWT keys"""
    print(f"📦 Creating Kubernetes secret in namespace: {namespace}")
    
    # Base64 encode the keys
    private_b64 = base64.b64encode(private_pem.encode()).decode()
    public_b64 = base64.b64encode(public_pem.encode()).decode()
    
    secret_yaml = f"""apiVersion: v1
kind: Secret
metadata:
  name: jwt-keys
  namespace: {namespace}
  labels:
    app: auth
    component: jwt-keys
type: Opaque
data:
  jwt-private.pem: {private_b64}
  jwt-public.pem: {public_b64}
"""
    
    # Apply to cluster
    try:
        result = subprocess.run(
            ['kubectl', 'apply', '-f', '-'],
            input=secret_yaml.encode(),
            capture_output=True,
            check=True
        )
        print(f"✅ Secret created: {result.stdout.decode().strip()}")
        return True
    except subprocess.CalledProcessError as e:
        print(f"❌ Failed to create secret: {e.stderr.decode()}")
        return False


def save_to_files(private_pem, public_pem, output_dir='.'):
    """Save keys to local files (for backup/manual deployment)"""
    import os
    
    os.makedirs(output_dir, exist_ok=True)
    
    with open(f'{output_dir}/jwt-private.pem', 'w') as f:
        f.write(private_pem)
    
    with open(f'{output_dir}/jwt-public.pem', 'w') as f:
        f.write(public_pem)
    
    print(f"💾 Keys saved to {output_dir}/")
    print("⚠️  IMPORTANT: Store jwt-private.pem securely and never commit to git!")


def main():
    parser = argparse.ArgumentParser(description='Generate JWT RSA keypair')
    parser.add_argument(
        '--namespace',
        default='ai-agents',
        help='Kubernetes namespace (default: ai-agents)'
    )
    parser.add_argument(
        '--save-local',
        action='store_true',
        help='Save keys to local files (for backup)'
    )
    parser.add_argument(
        '--output-dir',
        default='./jwt-keys',
        help='Directory to save keys (default: ./jwt-keys)'
    )
    
    args = parser.parse_args()
    
    # Generate keypair
    private_pem, public_pem = generate_rsa_keypair()
    
    # Create Kubernetes secret
    success = create_kubernetes_secret(args.namespace, private_pem, public_pem)
    
    if success:
        print("\n✅ JWT keys successfully deployed to Kubernetes!")
        print(f"   Secret name: jwt-keys")
        print(f"   Namespace: {args.namespace}")
        print("\n📝 Next steps:")
        print("   1. Verify secret: kubectl get secret jwt-keys -n ai-agents")
        print("   2. Deploy Auth service")
        print("   3. Public key will be exposed at: http://auth:5000/jwks")
    
    # Optionally save to local files
    if args.save_local:
        save_to_files(private_pem, public_pem, args.output_dir)
        print(f"\n⚠️  Remember to add '{args.output_dir}/' to .gitignore!")


if __name__ == '__main__':
    main()