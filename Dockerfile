# Use Python slim image
FROM python:3.9-slim

# Set working directory
WORKDIR /app

# Copy requirements first for better caching
COPY requirements.txt .

# Install dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy application files
COPY . .

# Create reports directory
RUN mkdir -p /app/reports

# Set environment variables
ENV PYTHONUNBUFFERED=1
ENV DRY_RUN=true
ENV OUTPUT_FORMAT=csv
ENV REPORT_PATH=/app/reports

# Run the auditor
ENTRYPOINT ["python", "s3_auditor.py"]