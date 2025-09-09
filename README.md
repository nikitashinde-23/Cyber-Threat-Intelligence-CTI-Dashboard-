# Cyber Threat Intelligence (CTI) Dashboard

A production-ready web-based dashboard for aggregating real-time threat intelligence feeds and performing threat lookups against multiple open APIs.

## 🔧 Features

- **Real-time Threat Intelligence Aggregation**: Pulls data from multiple sources
- **Multi-API Threat Lookups**: VirusTotal, AbuseIPDB, AlienVault OTX integration
- **Interactive Dashboard**: Real-time statistics and visualizations
- **Bulk IOC Processing**: Handle up to 100 IOCs at once
- **IOC Tagging System**: Organize and categorize indicators
- **Data Export**: CSV and JSON export capabilities
- **Rate Limiting**: Built-in API rate limiting and quota management
- **Security Hardened**: Input validation, XSS protection, CSRF tokens
- **Production Ready**: Docker support, logging, monitoring

## 📋 Architecture

```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   Frontend      │    │    Flask App    │    │   MongoDB       │
│   (Bootstrap)   │◄──►│   (Python)      │◄──►│   Database      │
│   + Charts.js   │    │   + APIs        │    │                 │
└─────────────────┘    └─────────────────┘    └─────────────────┘
                              │
                              ▼
                    ┌─────────────────┐
                    │  External APIs  │
                    │  • VirusTotal   │
                    │  • AbuseIPDB    │
                    │  • OTX          │
                    │  • Threat Feeds │
                    └─────────────────┘
```

## 🚀 Quick Start

### Option 1: Docker (Recommended)

1. **Clone the repository**
```bash
git clone <repository-url>
cd cti-dashboard
```

2. **Create environment file**
```bash
cp .env.example .env
# Edit .env with your API keys
```

3. **Start with Docker Compose**
```bash
# Development
docker-compose up -d

# Production (with Nginx)
docker-compose --profile production up -d
```

4. **Access the dashboard**
- Open http://localhost:5000 (development)
- Open http://localhost (production with Nginx)

### Option 2: Manual Installation

1. **Prerequisites**
```bash
# Install Python 3.11+, MongoDB, and Redis (optional)
python --version  # Should be 3.11+
mongod --version  # MongoDB 5.0+
```

2. **Install dependencies**
```bash
pip install -r requirements.txt
```

3. **Set environment variables**
```bash
export MONGODB_URI="mongodb://localhost:27017/cti_dashboard"
export VIRUSTOTAL_API_KEY="your-virustotal-api-key"
export ABUSEIPDB_API_KEY="your-abuseipdb-api-key"
export SECRET_KEY="your-secret-key"
```

4. **Run the application**
```bash
python app.py
```

## ⚙️ Configuration

### Environment Variables

Create a `.env` file with the following variables:

```bash
# Flask Configuration
SECRET_KEY=your-super-secret-key-change-in-production
FLASK_ENV=development
DEBUG=True
HOST=0.0.0.0
PORT=5000

# Database Configuration
MONGODB_URI=mongodb://localhost:27017/cti_dashboard
MONGODB_DATABASE=cti_dashboard

# API Keys
VIRUSTOTAL_API_KEY=your-virustotal-api-key
ABUSEIPDB_API_KEY=your-abuseipdb-api-key
OTXV2_API_KEY=your-otx-api-key

# Security
SESSION_COOKIE_SECURE=False  # Set to True in production with HTTPS

# Rate Limiting
RATELIMIT_STORAGE_URL=memory://  # Use redis:// for production

# Application Settings
MAX_BULK_LOOKUP=100
DATA_RETENTION_DAYS=90
THREAT_FEED_INTERVAL=3600

# Logging
LOG_LEVEL=INFO

# Threat Feeds
OPENPHISH_ENABLED=True
MALWARE_DOMAINS_ENABLED=True
ABUSE_CH_ENABLED=True
```

### API Key Setup

1. **VirusTotal API**
   - Sign up at https://www.virustotal.com/
   - Get your API key from your profile
   - Free tier: 4 requests/minute

2. **AbuseIPDB API**
   - Sign up at https://www.abuseipdb.com/
   - Get your API key from account settings
   - Free tier: 1,000 requests/day

3. **AlienVault OTX API** (Optional)
   - Sign up at https://otx.alienvault.com/
   - Get your API key from account settings
   - Free tier: 10 requests/minute

## 📁 Project Structure

```
cti-dashboard/
├── app.py                 # Main Flask application
├── config/
│   └── settings.py        # Configuration management
├── database/
│   └── db_manager.py      # Database operations
├── api/
│   └── threat_intel_apis.py # API integrations
├── utils/
│   ├── data_processor.py  # Data processing utilities
│   └── security.py        # Security utilities
├── templates/
│   ├── dashboard.html     # Main dashboard template
│   └── error.html         # Error page template
├── static/
│   ├── css/              # Custom CSS files
│   └── js/               # Custom JavaScript files
├── logs/                 # Application logs
├── requirements.txt      # Python dependencies
├── Dockerfile           # Docker configuration
├── docker-compose.yml   # Docker Compose setup
├── nginx.conf          # Nginx configuration
└── README.md           # This file
```

## 🔐 Security Features

### Input Validation
- Strict IOC format validation
- SQL injection prevention
- XSS protection with input sanitization
- File upload restrictions

### Rate Limiting
- API rate limiting per IP
- Configurable rate limits per endpoint
- Redis-backed rate limiting for production

### Security Headers
- Content Security Policy (CSP)
- X-Frame-Options
- X-Content-Type-Options
- Strict-Transport-Security (HSTS)

### Data Security
- Secure session handling
- CSRF protection
- Environment-based configuration
- Secure password hashing (if auth is added)

## 📊 API Endpoints

### Core Endpoints

| Endpoint | Method | Description | Rate Limit |
|----------|--------|-------------|------------|
| `/` | GET | Main dashboard | - |
| `/api/threat-lookup` | POST | Single IOC lookup | 30/min |
| `/api/bulk-lookup` | POST | Bulk IOC lookup | 5/min |
| `/api/tag-ioc` | POST | Tag an IOC | 50/hour |
| `/api/export/{format}` | GET | Export data | 10/hour |
| `/api/dashboard-stats` | GET | Dashboard statistics | - |
| `/api/threat-trends` | GET | Threat trend data | - |
| `/api/recent-threats` | GET | Recent threats | - |

### Request Examples

**Single IOC Lookup:**
```bash
curl -X POST http://localhost:5000/api/threat-lookup \
  -H "Content-Type: application/json" \
  -d '{"ioc": "8.8.8.8", "type": "ip"}'
```

**Bulk Lookup:**
```bash
curl -X POST http://localhost:5000/api/bulk-lookup \
  -H "Content-Type: application/json" \
  -d '{"iocs": ["8.8.8.8", "google.com", "malicious-hash"]}'
```

**Tag IOC:**
```bash
curl -X POST http://localhost:5000/api/tag-ioc \
  -H "Content-Type: application/json" \
  -d '{"ioc": "8.8.8.8", "tags": ["whitelist", "dns"]}'
```

## 🎯 Threat Intelligence Sources

### Active APIs
- **VirusTotal**: File/URL/IP/domain reputation
- **AbuseIPDB**: IP address abuse reports
- **AlienVault OTX**: Threat intelligence pulses

### Threat Feeds
- **OpenPhish**: Real-time phishing URLs
- **Malware Domains**: Known malicious domains
- **Abuse.ch URLhaus**: Malware URLs

### Feed Update Schedule
- High-priority feeds: Every 30 minutes
- Standard feeds: Every hour
- Bulk feeds: Every 6 hours

## 📈 Monitoring and Logging

### Logging Levels
```python
# Application logs
INFO: Normal operations, feed updates
WARNING: Rate limits, invalid requests
ERROR: API failures, database errors
CRITICAL: Security events, system failures
```

### Log Files
```
logs/
├── cti_dashboard.log    # Main application log
├── api_requests.log     # API request/response log
└── security.log         # Security events log
```

### Metrics Tracking
- Total IOCs processed
- API response times
- Rate limit violations
- Feed update success/failure rates
- Database query performance

## 🚢 Production Deployment

### Docker Production Setup

1. **Configure environment**
```bash
# Set production environment variables
export FLASK_ENV=production
export DEBUG=False
export SESSION_COOKIE_SECURE=True
```

2. **Use production compose file**
```bash
docker-compose -f docker-compose.prod.yml up -d
```

3. **Setup SSL with Let's Encrypt**
```bash
# Install certbot
sudo apt install certbot python3-certbot-nginx

# Get SSL certificate
sudo certbot --nginx -d yourdomain.com
```

### Manual Production Setup

1. **Use a production WSGI server**
```bash
# Install gunicorn
pip install gunicorn

# Run with gunicorn
gunicorn --bind 0.0.0.0:5000 --workers 4 app:app
```

2. **Setup reverse proxy (Nginx)**
```nginx
server {
    listen 80;
    server_name yourdomain.com;
    
    location / {
        proxy_pass http://127.0.0.1:5000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

3. **Setup systemd service**
```ini
[Unit]
Description=CTI Dashboard
After=network.target

[Service]
User=cti
Group=cti
WorkingDirectory=/opt/cti-dashboard
ExecStart=/opt/cti-dashboard/venv/bin/gunicorn --bind 0.0.0.0:5000 app:app
Restart=always

[Install]
WantedBy=multi-user.target
```

## 🔧 Maintenance

### Database Maintenance
```bash
# Backup database
mongodump --uri="mongodb://localhost:27017/cti_dashboard" --out=/backups/

# Restore database
mongorestore --uri="mongodb://localhost:27017/cti_dashboard" /backups/cti_dashboard/

# Cleanup old data (automated)
# Configurable via DATA_RETENTION_DAYS environment variable
```

### Feed Management
```bash
# Manual feed refresh
curl -X POST http://localhost:5000/api/refresh-feeds

# Check feed status
curl http://localhost:5000/api/feed-status
```

### Performance Optimization
- Enable MongoDB indexes (auto-created)
- Use Redis for rate limiting in production
- Configure appropriate worker counts for gunicorn
- Monitor memory usage and scale accordingly

## 🐛 Troubleshooting

### Common Issues

**MongoDB Connection Error**
```bash
# Check if MongoDB is running
sudo systemctl status mongod

# Check connection string
echo $MONGODB_URI
```

**API Rate Limits**
```python
# Check current quotas
curl http://localhost:5000/api/quota-status
```

**Missing Dependencies**
```bash
# Reinstall requirements
pip install -r requirements.txt --force-reinstall
```

**Docker Issues**
```bash
# Rebuild containers
docker-compose down
docker-compose build --no-cache
docker-compose up -d
```

### Debug Mode

Enable debug mode for development:
```bash
export DEBUG=True
export FLASK_ENV=development
python app.py
```

### Log Analysis
```bash
# Monitor logs in real-time
tail -f logs/cti_dashboard.log

# Search for errors
grep -E "(ERROR|CRITICAL)" logs/cti_dashboard.log

# Analyze API performance
grep "response_time" logs/api_requests.log | awk '{print $NF}' | sort -n
```

## 🧪 Testing

### Unit Tests
```bash
# Install test dependencies
pip install pytest pytest-flask pytest-cov

# Run tests
pytest tests/ -v

# Run with coverage
pytest --cov=app tests/
```

### Integration Tests
```bash
# Test API endpoints
python -m pytest tests/test_api.py -v

# Test database operations
python -m pytest tests/test_database.py -v
```

### Load Testing
```bash
# Install testing tools
pip install locust

# Run load tests
locust -f tests/load_test.py --host=http://localhost:5000
```

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

### Development Setup
```bash
# Install development dependencies
pip install -r requirements-dev.txt

# Setup pre-commit hooks
pre-commit install

# Run code formatting
black .
flake8 .
```

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🔗 References

- [VirusTotal API Documentation](https://developers.virustotal.com/)
- [AbuseIPDB API Documentation](https://docs.abuseipdb.com/)
- [AlienVault OTX API Documentation](https://otx.alienvault.com/api)
- [Flask Documentation](https://flask.palletsprojects.com/)
- [MongoDB Documentation](https://docs.mongodb.com/)

## 📞 Support

- Create an issue for bug reports
- Join our community discussions
- Check the troubleshooting guide
- Review the API documentation

---

**⚠️ Security Notice**: This application handles threat intelligence data. Ensure you:
- Use strong API keys and rotate them regularly
- Enable HTTPS in production
- Regularly update dependencies
- Monitor logs for suspicious activity
- Follow your organization's security policies