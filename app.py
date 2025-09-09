"""
Cyber Threat Intelligence (CTI) Dashboard
Main Flask Application

Author: CTI Development Team
Version: 1.0.0
Description: Production-ready CTI dashboard for threat intelligence aggregation and analysis
"""

from flask import Flask, render_template, request, jsonify, send_file
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import os
import json
import csv
import io
from datetime import datetime, timedelta
import logging
from werkzeug.utils import secure_filename
import threading
import time
from apscheduler.schedulers.background import BackgroundScheduler

# Import our custom modules
from database.db_manager import DatabaseManager
from api.threat_intel_apis import ThreatIntelAPI
from utils.data_processor import DataProcessor
from utils.security import SecurityManager
from config.settings import Config

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('logs/cti_dashboard.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# Initialize Flask app
app = Flask(__name__)
app.config.from_object(Config)

# Initialize extensions
cors = CORS(app)
limiter = Limiter(
    app,
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"]
)

# Initialize core components
db_manager = DatabaseManager()
threat_api = ThreatIntelAPI()
data_processor = DataProcessor()
security_manager = SecurityManager()

# Global scheduler for background tasks
scheduler = BackgroundScheduler()
scheduler.start()

@app.route('/')
def dashboard():
    """Main dashboard page"""
    try:
        # Get dashboard statistics
        stats = db_manager.get_dashboard_stats()
        recent_threats = db_manager.get_recent_threats(limit=10)
        threat_trends = db_manager.get_threat_trends(days=7)
        
        return render_template('dashboard.html', 
                             stats=stats, 
                             recent_threats=recent_threats,
                             threat_trends=threat_trends)
    except Exception as e:
        logger.error(f"Dashboard error: {str(e)}")
        return render_template('error.html', error="Dashboard temporarily unavailable"), 500

@app.route('/api/threat-lookup', methods=['POST'])
@limiter.limit("30 per minute")
def threat_lookup():
    """Perform threat intelligence lookup on IOCs"""
    try:
        data = request.get_json()
        ioc = data.get('ioc', '').strip()
        ioc_type = data.get('type', 'auto')
        
        if not ioc:
            return jsonify({'error': 'IOC is required'}), 400
        
        # Validate and sanitize input
        if not security_manager.validate_ioc(ioc, ioc_type):
            return jsonify({'error': 'Invalid IOC format'}), 400
        
        # Determine IOC type if auto-detection is requested
        if ioc_type == 'auto':
            ioc_type = data_processor.detect_ioc_type(ioc)
        
        # Perform lookup across multiple sources
        results = {
            'ioc': ioc,
            'type': ioc_type,
            'timestamp': datetime.utcnow().isoformat(),
            'sources': {}
        }
        
        # VirusTotal lookup
        if app.config.get('VIRUSTOTAL_API_KEY'):
            vt_result = threat_api.virustotal_lookup(ioc, ioc_type)
            results['sources']['virustotal'] = vt_result
        
        # AbuseIPDB lookup (for IPs only)
        if ioc_type == 'ip' and app.config.get('ABUSEIPDB_API_KEY'):
            abuse_result = threat_api.abuseipdb_lookup(ioc)
            results['sources']['abuseipdb'] = abuse_result
        
        # Calculate overall threat score
        results['threat_score'] = data_processor.calculate_threat_score(results['sources'])
        results['risk_level'] = data_processor.get_risk_level(results['threat_score'])
        
        # Store lookup in database
        db_manager.store_lookup(results)
        
        return jsonify(results)
        
    except Exception as e:
        logger.error(f"Threat lookup error: {str(e)}")
        return jsonify({'error': 'Lookup failed'}), 500

@app.route('/api/bulk-lookup', methods=['POST'])
@limiter.limit("5 per minute")
def bulk_lookup():
    """Perform bulk threat intelligence lookup"""
    try:
        data = request.get_json()
        iocs = data.get('iocs', [])
        
        if not iocs or len(iocs) > 100:  # Limit bulk requests
            return jsonify({'error': 'Invalid IOC list (max 100)'}), 400
        
        results = []
        for ioc in iocs:
            try:
                # Individual lookup for each IOC
                ioc_type = data_processor.detect_ioc_type(ioc)
                if security_manager.validate_ioc(ioc, ioc_type):
                    lookup_result = perform_single_lookup(ioc, ioc_type)
                    results.append(lookup_result)
            except Exception as e:
                logger.warning(f"Failed to lookup {ioc}: {str(e)}")
                continue
        
        return jsonify({'results': results, 'count': len(results)})
        
    except Exception as e:
        logger.error(f"Bulk lookup error: {str(e)}")
        return jsonify({'error': 'Bulk lookup failed'}), 500

@app.route('/api/tag-ioc', methods=['POST'])
def tag_ioc():
    """Add tags to IOCs"""
    try:
        data = request.get_json()
        ioc = data.get('ioc')
        tags = data.get('tags', [])
        
        if not ioc or not tags:
            return jsonify({'error': 'IOC and tags are required'}), 400
        
        # Sanitize tags
        clean_tags = [security_manager.sanitize_input(tag) for tag in tags]
        
        # Update IOC tags in database
        result = db_manager.update_ioc_tags(ioc, clean_tags)
        
        return jsonify({'success': True, 'tags': clean_tags})
        
    except Exception as e:
        logger.error(f"Tag IOC error: {str(e)}")
        return jsonify({'error': 'Failed to tag IOC'}), 500

@app.route('/api/export/<format>')
@limiter.limit("10 per hour")
def export_data(format):
    """Export threat intelligence data"""
    try:
        days = request.args.get('days', 7, type=int)
        ioc_type = request.args.get('type', 'all')
        
        # Get data from database
        data = db_manager.get_export_data(days=days, ioc_type=ioc_type)
        
        if format.lower() == 'csv':
            output = io.StringIO()
            writer = csv.DictWriter(output, fieldnames=['ioc', 'type', 'threat_score', 'risk_level', 'timestamp', 'tags'])
            writer.writeheader()
            writer.writerows(data)
            
            # Create file-like object
            mem = io.BytesIO()
            mem.write(output.getvalue().encode('utf-8'))
            mem.seek(0)
            
            return send_file(
                mem,
                as_attachment=True,
                download_name=f'cti_export_{datetime.now().strftime("%Y%m%d")}.csv',
                mimetype='text/csv'
            )
        
        elif format.lower() == 'json':
            return jsonify({
                'export_date': datetime.utcnow().isoformat(),
                'data_count': len(data),
                'data': data
            })
        
        else:
            return jsonify({'error': 'Unsupported format'}), 400
            
    except Exception as e:
        logger.error(f"Export error: {str(e)}")
        return jsonify({'error': 'Export failed'}), 500

@app.route('/api/dashboard-stats')
def dashboard_stats():
    """Get real-time dashboard statistics"""
    try:
        stats = db_manager.get_dashboard_stats()
        return jsonify(stats)
    except Exception as e:
        logger.error(f"Dashboard stats error: {str(e)}")
        return jsonify({'error': 'Failed to get statistics'}), 500

@app.route('/api/threat-trends')
def threat_trends():
    """Get threat trends for visualization"""
    try:
        days = request.args.get('days', 7, type=int)
        trends = db_manager.get_threat_trends(days=days)
        return jsonify(trends)
    except Exception as e:
        logger.error(f"Threat trends error: {str(e)}")
        return jsonify({'error': 'Failed to get trends'}), 500

@app.route('/api/recent-threats')
def recent_threats():
    """Get recent threat detections"""
    try:
        limit = request.args.get('limit', 50, type=int)
        threats = db_manager.get_recent_threats(limit=limit)
        return jsonify(threats)
    except Exception as e:
        logger.error(f"Recent threats error: {str(e)}")
        return jsonify({'error': 'Failed to get recent threats'}), 500

def perform_single_lookup(ioc, ioc_type):
    """Helper function for individual IOC lookup"""
    results = {
        'ioc': ioc,
        'type': ioc_type,
        'timestamp': datetime.utcnow().isoformat(),
        'sources': {}
    }
    
    # VirusTotal lookup
    if app.config.get('VIRUSTOTAL_API_KEY'):
        vt_result = threat_api.virustotal_lookup(ioc, ioc_type)
        results['sources']['virustotal'] = vt_result
    
    # AbuseIPDB lookup (for IPs only)
    if ioc_type == 'ip' and app.config.get('ABUSEIPDB_API_KEY'):
        abuse_result = threat_api.abuseipdb_lookup(ioc)
        results['sources']['abuseipdb'] = abuse_result
    
    # Calculate threat score
    results['threat_score'] = data_processor.calculate_threat_score(results['sources'])
    results['risk_level'] = data_processor.get_risk_level(results['threat_score'])
    
    return results

def fetch_threat_feeds():
    """Background task to fetch threat intelligence feeds"""
    logger.info("Starting threat feed collection...")
    try:
        # Fetch feeds from various sources
        feeds_data = threat_api.fetch_all_feeds()
        
        # Process and store in database
        for feed_name, data in feeds_data.items():
            processed_data = data_processor.process_feed_data(data, feed_name)
            db_manager.store_feed_data(processed_data, feed_name)
        
        logger.info(f"Successfully processed {len(feeds_data)} threat feeds")
        
    except Exception as e:
        logger.error(f"Threat feed collection error: {str(e)}")

# Schedule background tasks
scheduler.add_job(
    func=fetch_threat_feeds,
    trigger="interval",
    hours=1,  # Run every hour
    id='threat_feed_job'
)

@app.errorhandler(404)
def not_found(error):
    return render_template('error.html', error="Page not found"), 404

@app.errorhandler(500)
def internal_error(error):
    return render_template('error.html', error="Internal server error"), 500

@app.errorhandler(429)
def ratelimit_handler(e):
    return jsonify({'error': 'Rate limit exceeded'}), 429

if __name__ == '__main__':
    # Ensure logs directory exists
    os.makedirs('logs', exist_ok=True)
    
    # Create necessary directories
    os.makedirs('static/css', exist_ok=True)
    os.makedirs('static/js', exist_ok=True)
    os.makedirs('templates', exist_ok=True)
    
    logger.info("Starting CTI Dashboard...")
    
    # Run the app
    app.run(
        host=app.config.get('HOST', '0.0.0.0'),
        port=app.config.get('PORT', 5000),
        debug=app.config.get('DEBUG', False)
    )