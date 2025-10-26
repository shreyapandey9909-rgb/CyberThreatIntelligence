from pymongo import MongoClient
from werkzeug.security import generate_password_hash, check_password_hash
from config import MONGO_URI

client = MongoClient(MONGO_URI)
db = client['cti_dashboard']
users = db['users']

def create_user(username, password):
    if users.find_one({"username": username}):
        return False, "Username already exists"
    hashed = generate_password_hash(password)
    users.insert_one({"username": username, "password": hashed})
    return True, "User created successfully"

def verify_user(username, password):
    user = users.find_one({"username": username})
    if user and check_password_hash(user["password"], password):
        return True
    return False
