#!/usr/bin/env python3
"""
Example usage of S3 Auditor as a Python module
"""

from s3_auditor import S3Auditor
import os

def example_programmatic_usage():
    """Example of using S3Auditor programmatically"""
    
    # Set up environment (normally done via .env file)
    os.environ['DRY_RUN'] = 'true'
    os.environ['OUTPUT_FORMAT'] = 'json'
    os.environ['REPORT_PATH'] = './example_reports'
    
    # Create auditor instance
    auditor = S3Auditor()
    
    # Option 1: Audit all buckets
    print("=== Auditing all buckets ===")
    auditor.run_audit()
    
    # Option 2: Audit specific buckets
    print("\n=== Auditing specific buckets ===")
    specific_buckets = ['my-app-logs', 'user-uploads']
    auditor.run_audit(specific_buckets)
    
    # Option 3: Custom checks on single bucket
    print("\n=== Custom single bucket audit ===")
    bucket_name = 'critical-data-bucket'
    
    # Reset issues list for clean results
    auditor.issues = []
    
    # Run individual checks
    public_issue = auditor.check_bucket_public_access(bucket_name)
    if public_issue:
        auditor.issues.append(public_issue)
        print(f"⚠️  Public access issue found: {public_issue['description']}")
    
    encryption_issue = auditor.check_bucket_encryption(bucket_name)
    if encryption_issue:
        auditor.issues.append(encryption_issue)
        print(f"⚠️  Encryption issue found: {encryption_issue['description']}")
    
    # Generate custom report
    if auditor.issues:
        auditor.generate_report()
        print(f"✅ Custom audit complete. Found {len(auditor.issues)} issues.")
    else:
        print("✅ No issues found in custom audit!")

def example_batch_processing():
    """Example of batch processing multiple AWS accounts"""
    
    # Different AWS account configurations
    accounts = [
        {
            'name': 'Production',
            'access_key': 'PROD_ACCESS_KEY',
            'secret_key': 'PROD_SECRET_KEY',
            'region': 'us-east-1'
        },
        {
            'name': 'Staging', 
            'access_key': 'STAGING_ACCESS_KEY',
            'secret_key': 'STAGING_SECRET_KEY',
            'region': 'us-west-2'
        }
    ]
    
    for account in accounts:
        print(f"\n=== Auditing {account['name']} Account ===")
        
        # Set account-specific credentials
        os.environ['AWS_ACCESS_KEY_ID'] = account['access_key']
        os.environ['AWS_SECRET_ACCESS_KEY'] = account['secret_key']
        os.environ['AWS_DEFAULT_REGION'] = account['region']
        os.environ['REPORT_PATH'] = f"./reports/{account['name'].lower()}"
        
        # Create new auditor for this account
        auditor = S3Auditor()
        auditor.run_audit()

def example_integration_with_alerting():
    """Example of integrating audit results with alerting systems"""
    
    auditor = S3Auditor()
    auditor.run_audit()
    
    # Check for high severity issues
    high_severity_issues = [
        issue for issue in auditor.issues 
        if issue['severity'] == 'HIGH'
    ]
    
    if high_severity_issues:
        print(f"🚨 ALERT: {len(high_severity_issues)} high severity issues found!")
        
        # In real implementation, you might:
        # - Send Slack notification
        # - Create JIRA ticket
        # - Send email alert
        # - Update monitoring dashboard
        
        for issue in high_severity_issues:
            print(f"   - {issue['bucket']}: {issue['description']}")
    
    # Calculate security score
    total_buckets = len(set(issue['bucket'] for issue in auditor.issues))
    if total_buckets > 0:
        issues_per_bucket = len(auditor.issues) / total_buckets
        security_score = max(0, 100 - (issues_per_bucket * 20))
        print(f"📊 Security Score: {security_score:.1f}/100")

if __name__ == '__main__':
    print("S3 Auditor - Example Usage")
    print("=" * 40)
    
    # Run examples (commented out to avoid actual AWS calls)
    # example_programmatic_usage()
    # example_batch_processing() 
    # example_integration_with_alerting()
    
    print("Examples ready to run - uncomment the function calls above!")
    print("Make sure to set up your AWS credentials first.")