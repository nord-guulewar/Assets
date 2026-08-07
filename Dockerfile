FROM python:3.9-slim

# Set working directory
WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    nmap \
    openssl \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy Python requirements
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy application files
COPY *.html .
COPY *.py .

# Expose ports for each tool
EXPOSE 5000 5001 5002 5003 5004 5005

# Run all services
CMD ["python", "scanner_backend.py"]
