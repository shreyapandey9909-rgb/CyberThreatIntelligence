from pymongo import MongoClient
from config import MONGO_URI
import pandas as pd
import os

client = MongoClient(MONGO_URI)
db = client.get_database('cti_dashboard')
collection = db.get_collection('threat_data')

def insert_record(data):
    # store raw document with insertion timestamp if missing
    if 'queried_at' not in data:
        from datetime import datetime
        data['queried_at'] = datetime.utcnow().isoformat()
    collection.insert_one(data)

def get_all_records(limit=500):
    # return list of records without _id for easier JSON serialization
    docs = list(collection.find().sort([('queried_at', -1)]).limit(limit))
    for d in docs:
        d.pop('_id', None)
    return docs

def export_csv(path=None):
    data = get_all_records(limit=10000)
    df = pd.DataFrame(data)
    
    if path is None:
        # Create exports directory if it doesn't exist
        base_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'exports')
        os.makedirs(base_path, exist_ok=True)
        
        # Get the most recent IP/domain from the data for the filename
        identifier = None
        if data:  # Check if there's any data
            latest_record = data[0]  # Most recent record (due to sort in get_all_records)
            if 'ip' in latest_record:
                identifier = str(latest_record['ip'])
            elif 'domain' in latest_record:
                identifier = str(latest_record['domain'])
        
        # Create a timestamp and combine with the IP/domain for unique filename
        timestamp = pd.Timestamp.now().strftime('%Y%m%d_%H%M%S')
        identifier_suffix = identifier if identifier else 'no_ioc'
            
        filename = f'cti_export_{identifier_suffix}.csv'
        # Replace any invalid filename characters
        filename = ''.join(c if c.isalnum() or c in '._-' else '_' for c in filename)
        path = os.path.join(base_path, filename)
    
    df.to_csv(path, index=False)
    return path
