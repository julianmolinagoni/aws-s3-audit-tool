# AWS S3 Security Audit Tool

A comprehensive Python tool for auditing AWS S3 buckets for security vulnerabilities and misconfigurations. Generates detailed reports in CSV or JSON format with actionable recommendations.

## Features

- **Security Checks**
  - Public access configuration
  - Server-side encryption status
  - Versioning configuration
  - Access logging setup
- **Flexible Authentication**
  - Environment variables
  - AWS CLI profiles
  - IAM roles (EC2/Lambda)
- **Multiple Output Formats**
  - CSV reports for spreadsheet analysis
  - JSON reports for programmatic processing
- **Safety First**
  - Dry-run mode by default
  - No modifications to AWS resources
  - Comprehensive error handling

## Installation

```bash
# Clone the repository
git clone https://github.com/julianmolinagoni/aws-s3-audit-tool.git
cd aws-s3-audit-tool

# Install dependencies
pip install -r requirements.txt

# Copy and configure environment file
cp .env.example .env
# Edit .env with your AWS credentials (optional)
```

## Configuration

### Option 1: Environment Variables
```bash
export AWS_ACCESS_KEY_ID="your_access_key"
export AWS_SECRET_ACCESS_KEY="your_secret_key"
export AWS_DEFAULT_REGION="us-east-1"
```

### Option 2: .env File
```bash
# Copy example and edit
cp .env.example .env
# Edit .env with your credentials
```

### Option 3: AWS CLI Profile
```bash
# Use existing AWS CLI configuration
aws configure
# Tool will automatically use default profile
```

## Usage

### Basic Usage
```bash
# Audit all buckets (dry-run mode)
python s3_auditor.py

# Audit specific buckets
python s3_auditor.py --buckets my-bucket-1 my-bucket-2

# Generate JSON report
python s3_auditor.py --format json

# Custom output directory
python s3_auditor.py --output ./custom-reports
```

### Advanced Usage
```bash
# Live mode (still read-only, just changes reporting)
python s3_auditor.py --live

# Audit with specific configuration
python s3_auditor.py --buckets prod-data --format json --output ./prod-audit
```

## Security Checks

| Check | Severity | Description |
|-------|----------|-------------|
| **Public Access** | HIGH | Detects buckets with public read/write access |
| **Missing Encryption** | MEDIUM | Identifies unencrypted buckets |
| **Versioning Disabled** | LOW | Checks for data protection via versioning |
| **No Access Logging** | LOW | Verifies audit trail configuration |

## Sample Output

### Terminal Output
```
Starting S3 Security Audit...
Mode: DRY RUN
Found 5 S3 buckets

HIGH SEVERITY (2 issues):
┌─────────────────┬─────────────────┬──────────────────────────────┐
│ Bucket          │ Issue           │ Description                  │
├─────────────────┼─────────────────┼──────────────────────────────┤
│ public-bucket   │ Public Access   │ Public ACLs allowed          │
│ legacy-bucket   │ Public Access   │ No public access block       │
└─────────────────┴─────────────────┴──────────────────────────────┘
```

### CSV Report
```csv
bucket,issue_type,severity,description,recommendation
public-bucket,Public Access,HIGH,Public ACLs allowed,Block public access unless specifically required
legacy-bucket,Missing Encryption,MEDIUM,Server-side encryption not configured,Enable AES-256 or KMS encryption
```

## Docker Support

```bash
# Build container
docker build -t aws-s3-audit-tool .

# Run with environment variables
docker run --rm \
  -e AWS_ACCESS_KEY_ID=your_key \
  -e AWS_SECRET_ACCESS_KEY=your_secret \
  -v $(pwd)/reports:/app/reports \
  aws-s3-audit-tool

# Run with .env file
docker run --rm \
  --env-file .env \
  -v $(pwd)/reports:/app/reports \
  aws-s3-audit-tool --format json
```

## CI/CD Integration

### GitHub Actions
```yaml
- name: S3 Security Audit
  run: |
    pip install -r requirements.txt
    python s3_auditor.py --format json --output ./audit-results
  env:
    AWS_ACCESS_KEY_ID: ${{ secrets.AWS_ACCESS_KEY_ID }}
    AWS_SECRET_ACCESS_KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
```

### Jenkins Pipeline
```groovy
stage('S3 Audit') {
    steps {
        sh 'python s3_auditor.py --format csv'
        archiveArtifacts artifacts: 'reports/*.csv'
    }
}
```

## Error Handling

The tool handles common AWS errors gracefully:
- **No Credentials**: Clear instructions for setup
- **Access Denied**: Continues with available permissions
- **Bucket Not Found**: Skips and continues audit
- **Rate Limiting**: Built-in retry logic

## Requirements

- Python 3.7+
- AWS credentials with S3 read permissions
- Required IAM permissions:
  - `s3:ListAllMyBuckets`
  - `s3:GetBucketPublicAccessBlock`
  - `s3:GetEncryptionConfiguration`
  - `s3:GetBucketVersioning`
  - `s3:GetBucketLogging`

## Contributing

1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Submit a pull request

## License

MIT License - See LICENSE file for details.

---

*Perfect for DevOps teams, security audits, and compliance reporting.*