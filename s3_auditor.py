#!/usr/bin/env python3
"""
AWS S3 Security Audit Tool
Scans S3 buckets for security issues and generates reports
"""

import os
import csv
import json
import argparse
from datetime import datetime
from typing import List, Dict, Any
import boto3
from botocore.exceptions import ClientError, NoCredentialsError
from dotenv import load_dotenv
from colorama import init, Fore, Style
from tabulate import tabulate

# Initialize colorama for cross-platform colored output
init()

class S3Auditor:
    def __init__(self):
        # Load environment variables from .env file
        load_dotenv()
        
        self.dry_run = os.getenv('DRY_RUN', 'true').lower() == 'true'
        self.output_format = os.getenv('OUTPUT_FORMAT', 'csv')
        self.report_path = os.getenv('REPORT_PATH', './reports')
        
        # Initialize AWS client
        self.s3_client = None
        self.s3_resource = None
        self.issues = []
        
        self._setup_aws_client()
        self._ensure_report_directory()

    def _setup_aws_client(self):
        """Initialize AWS S3 client with credentials from env or AWS profile"""
        try:
            # Try environment variables first
            aws_access_key = os.getenv('AWS_ACCESS_KEY_ID')
            aws_secret_key = os.getenv('AWS_SECRET_ACCESS_KEY')
            aws_region = os.getenv('AWS_DEFAULT_REGION', 'us-east-1')
            
            if aws_access_key and aws_secret_key:
                print(f"{Fore.YELLOW}Using credentials from environment variables{Style.RESET_ALL}")
                self.s3_client = boto3.client(
                    's3',
                    aws_access_key_id=aws_access_key,
                    aws_secret_access_key=aws_secret_key,
                    region_name=aws_region
                )
                self.s3_resource = boto3.resource(
                    's3',
                    aws_access_key_id=aws_access_key,
                    aws_secret_access_key=aws_secret_key,
                    region_name=aws_region
                )
            else:
                # Fall back to AWS CLI profile or IAM role
                print(f"{Fore.YELLOW}Using AWS CLI profile or IAM role{Style.RESET_ALL}")
                self.s3_client = boto3.client('s3')
                self.s3_resource = boto3.resource('s3')
                
        except NoCredentialsError:
            print(f"{Fore.RED}Error: No AWS credentials found. Please set up credentials via:{Style.RESET_ALL}")
            print("1. Environment variables (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY)")
            print("2. AWS CLI: aws configure")
            print("3. IAM role (if running on EC2)")
            exit(1)

    def _ensure_report_directory(self):
        """Create reports directory if it doesn't exist"""
        os.makedirs(self.report_path, exist_ok=True)

    def list_buckets(self) -> List[str]:
        """Get list of all S3 buckets"""
        try:
            response = self.s3_client.list_buckets()
            buckets = [bucket['Name'] for bucket in response['Buckets']]
            print(f"{Fore.GREEN}Found {len(buckets)} S3 buckets{Style.RESET_ALL}")
            return buckets
        except ClientError as e:
            print(f"{Fore.RED}Error listing buckets: {e}{Style.RESET_ALL}")
            return []

    def check_bucket_public_access(self, bucket_name: str) -> Dict[str, Any]:
        """Check if bucket has public access enabled"""
        issue = {
            'bucket': bucket_name,
            'issue_type': 'Public Access',
            'severity': 'HIGH',
            'description': '',
            'recommendation': 'Block public access unless specifically required'
        }
        
        try:
            # Check public access block configuration
            response = self.s3_client.get_public_access_block(Bucket=bucket_name)
            config = response['PublicAccessBlockConfiguration']
            
            public_issues = []
            if not config.get('BlockPublicAcls', False):
                public_issues.append('Public ACLs allowed')
            if not config.get('IgnorePublicAcls', False):
                public_issues.append('Public ACLs not ignored')
            if not config.get('BlockPublicPolicy', False):
                public_issues.append('Public bucket policies allowed')
            if not config.get('RestrictPublicBuckets', False):
                public_issues.append('Public bucket access not restricted')
            
            if public_issues:
                issue['description'] = f"Public access enabled: {', '.join(public_issues)}"
                return issue
                
        except ClientError as e:
            if e.response['Error']['Code'] == 'NoSuchPublicAccessBlockConfiguration':
                issue['description'] = 'No public access block configuration (defaults to public)'
                return issue
        
        return None

    def check_bucket_encryption(self, bucket_name: str) -> Dict[str, Any]:
        """Check if bucket has encryption enabled"""
        try:
            self.s3_client.get_bucket_encryption(Bucket=bucket_name)
            return None  # Encryption is enabled
        except ClientError as e:
            if e.response['Error']['Code'] == 'ServerSideEncryptionConfigurationNotFoundError':
                return {
                    'bucket': bucket_name,
                    'issue_type': 'Missing Encryption',
                    'severity': 'MEDIUM',
                    'description': 'Server-side encryption not configured',
                    'recommendation': 'Enable AES-256 or KMS encryption'
                }
        return None

    def check_bucket_versioning(self, bucket_name: str) -> Dict[str, Any]:
        """Check if bucket has versioning enabled"""
        try:
            response = self.s3_client.get_bucket_versioning(Bucket=bucket_name)
            status = response.get('Status', 'Disabled')
            
            if status != 'Enabled':
                return {
                    'bucket': bucket_name,
                    'issue_type': 'Versioning Disabled',
                    'severity': 'LOW',
                    'description': f'Versioning status: {status}',
                    'recommendation': 'Enable versioning for data protection'
                }
        except ClientError:
            pass
        return None

    def check_bucket_logging(self, bucket_name: str) -> Dict[str, Any]:
        """Check if bucket has access logging enabled"""
        try:
            response = self.s3_client.get_bucket_logging(Bucket=bucket_name)
            if 'LoggingEnabled' not in response:
                return {
                    'bucket': bucket_name,
                    'issue_type': 'No Access Logging',
                    'severity': 'LOW',
                    'description': 'Access logging not configured',
                    'recommendation': 'Enable access logging for audit trails'
                }
        except ClientError:
            pass
        return None

    def audit_bucket(self, bucket_name: str):
        """Run all security checks on a single bucket"""
        print(f"  Auditing bucket: {bucket_name}")
        
        # Run all security checks
        checks = [
            self.check_bucket_public_access,
            self.check_bucket_encryption,
            self.check_bucket_versioning,
            self.check_bucket_logging
        ]
        
        for check in checks:
            try:
                issue = check(bucket_name)
                if issue:
                    self.issues.append(issue)
            except Exception as e:
                print(f"    {Fore.YELLOW}Warning: {check.__name__} failed for {bucket_name}: {e}{Style.RESET_ALL}")

    def run_audit(self, bucket_names: List[str] = None):
        """Run security audit on specified buckets or all buckets"""
        print(f"{Fore.CYAN}Starting S3 Security Audit...{Style.RESET_ALL}")
        print(f"Mode: {'DRY RUN' if self.dry_run else 'LIVE'}")
        
        if bucket_names:
            buckets = bucket_names
        else:
            buckets = self.list_buckets()
        
        if not buckets:
            print(f"{Fore.RED}No buckets to audit{Style.RESET_ALL}")
            return
        
        # Audit each bucket
        for bucket in buckets:
            self.audit_bucket(bucket)
        
        # Display results
        self.display_results()
        self.generate_report()

    def display_results(self):
        """Display audit results in terminal"""
        if not self.issues:
            print(f"\n{Fore.GREEN}✓ No security issues found!{Style.RESET_ALL}")
            return
        
        print(f"\n{Fore.RED}Found {len(self.issues)} security issues:{Style.RESET_ALL}")
        
        # Group by severity
        high_issues = [i for i in self.issues if i['severity'] == 'HIGH']
        medium_issues = [i for i in self.issues if i['severity'] == 'MEDIUM']
        low_issues = [i for i in self.issues if i['severity'] == 'LOW']
        
        for severity, issues, color in [
            ('HIGH', high_issues, Fore.RED),
            ('MEDIUM', medium_issues, Fore.YELLOW),
            ('LOW', low_issues, Fore.BLUE)
        ]:
            if issues:
                print(f"\n{color}{severity} SEVERITY ({len(issues)} issues):{Style.RESET_ALL}")
                table_data = []
                for issue in issues:
                    table_data.append([
                        issue['bucket'],
                        issue['issue_type'],
                        issue['description']
                    ])
                print(tabulate(table_data, headers=['Bucket', 'Issue', 'Description'], tablefmt='grid'))

    def generate_report(self):
        """Generate audit report in specified format"""
        if not self.issues:
            return
        
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        
        if self.output_format.lower() == 'csv':
            self._generate_csv_report(timestamp)
        elif self.output_format.lower() == 'json':
            self._generate_json_report(timestamp)
        else:
            print(f"{Fore.YELLOW}Unknown output format: {self.output_format}{Style.RESET_ALL}")

    def _generate_csv_report(self, timestamp: str):
        """Generate CSV report"""
        filename = f"{self.report_path}/s3_audit_{timestamp}.csv"
        
        with open(filename, 'w', newline='', encoding='utf-8') as csvfile:
            fieldnames = ['bucket', 'issue_type', 'severity', 'description', 'recommendation']
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            
            writer.writeheader()
            for issue in self.issues:
                writer.writerow(issue)
        
        print(f"{Fore.GREEN}CSV report saved: {filename}{Style.RESET_ALL}")

    def _generate_json_report(self, timestamp: str):
        """Generate JSON report"""
        filename = f"{self.report_path}/s3_audit_{timestamp}.json"
        
        report_data = {
            'audit_timestamp': datetime.now().isoformat(),
            'total_issues': len(self.issues),
            'issues_by_severity': {
                'HIGH': len([i for i in self.issues if i['severity'] == 'HIGH']),
                'MEDIUM': len([i for i in self.issues if i['severity'] == 'MEDIUM']),
                'LOW': len([i for i in self.issues if i['severity'] == 'LOW'])
            },
            'issues': self.issues
        }
        
        with open(filename, 'w', encoding='utf-8') as jsonfile:
            json.dump(report_data, jsonfile, indent=2)
        
        print(f"{Fore.GREEN}JSON report saved: {filename}{Style.RESET_ALL}")

def main():
    parser = argparse.ArgumentParser(description='AWS S3 Security Audit Tool')
    parser.add_argument('--buckets', nargs='+', help='Specific bucket names to audit')
    parser.add_argument('--dry-run', action='store_true', help='Run in dry-run mode (default)')
    parser.add_argument('--live', action='store_true', help='Run in live mode')
    parser.add_argument('--format', choices=['csv', 'json'], default='csv', help='Output format')
    parser.add_argument('--output', help='Output directory for reports')
    
    args = parser.parse_args()
    
    # Override environment variables with command line args
    if args.dry_run or not args.live:
        os.environ['DRY_RUN'] = 'true'
    if args.live:
        os.environ['DRY_RUN'] = 'false'
    if args.format:
        os.environ['OUTPUT_FORMAT'] = args.format
    if args.output:
        os.environ['REPORT_PATH'] = args.output
    
    # Run the audit
    auditor = S3Auditor()
    auditor.run_audit(args.buckets)

if __name__ == '__main__':
    main()