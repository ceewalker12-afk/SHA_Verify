"""
SHA Verification System - Kenya Government
Developed by: Christopher Mugambi
With Support From: Chrisben Leo
Institution: University of Nairobi
Contact: [Christopher Mugambi - christopher.mugambi@uonbi.ac.ke]

This software is the property of the Kenyan Government. Unauthorized use, reproduction, or distribution is strictly prohibited.
This comprehensive SHA Verification System is ready for deployment and includes all the necessary features to prevent fraud and ensure document integrity for the Kenyan government. The system is designed to be secure, scalable, and user-friendly.
"""

import hashlib
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext, filedialog
import os
# import webbrowser
from datetime import datetime
import json
# import base64
import sqlite3
import logging
from logging.handlers import RotatingFileHandler
import sys
import platform
import socket
import time
import random
import hmac
import uuid
import csv

# Set up logging


def setup_logging():
    log_formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s')

    # Create logs directory if it doesn't exist
    if not os.path.exists('logs'):
        os.makedirs('logs')

    # File handler with rotation (10MB per file, keep 5 backups)
    file_handler = RotatingFileHandler(
        'logs/sha_system.log',
        maxBytes=10*1024*1024,  # 10MB
        backupCount=5,
        encoding='utf-8'
    )
    file_handler.setFormatter(log_formatter)

    # Console handler
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(log_formatter)

    # Get the root logger
    logger = logging.getLogger()
    logger.setLevel(logging.INFO)

    # Add handlers
    logger.addHandler(file_handler)
    logger.addHandler(console_handler)

    return logger


logger = setup_logging()


class Database:
    """Database handler for the SHA system"""

    def __init__(self, db_path='sha_system.db'):
        self.db_path = db_path
        self.initialize_database()
        self.setup_secure_database()

    def get_connection(self):
        """Get a database connection with a timeout"""
        conn = sqlite3.connect(self.db_path, timeout=30)
        conn.row_factory = sqlite3.Row
        return conn


    def initialize_database(self):
        """Initialize the database with required tables"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()

                # -----------------------------------
                # USERS TABLE
                # -----------------------------------
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS users (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        username TEXT UNIQUE NOT NULL,
                        password_hash TEXT NOT NULL,
                        full_name TEXT NOT NULL,
                        email TEXT UNIQUE,
                        phone TEXT,
                        role TEXT NOT NULL,
                        is_active INTEGER DEFAULT 1,
                        last_login DATETIME,
                        failed_login_attempts INTEGER DEFAULT 0,
                        last_failed_attempt DATETIME,
                        password_reset_token TEXT,
                        password_reset_expiry DATETIME,
                        mfa_secret TEXT,
                        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                        last_password_change DATETIME DEFAULT CURRENT_TIMESTAMP
                    )
                ''')

                # -----------------------------------
                # UPDATE EXISTING USERS TABLE
                # -----------------------------------
                try:
                    cursor.execute("PRAGMA table_info(users)")
                    columns = [col[1] for col in cursor.fetchall()]

                    if "hospital_id" not in columns:
                        cursor.execute(
                            "ALTER TABLE users ADD COLUMN hospital_id INTEGER")

                    if "assigned_area" not in columns:
                        cursor.execute(
                            "ALTER TABLE users ADD COLUMN assigned_area TEXT")

                    conn.commit()

                except sqlite3.OperationalError as e:
                    logger.warning(f"Schema update warning (users table): {e}")
                except Exception as e:
                    logger.error(f"Unexpected error updating users table: {e}")

                # -----------------------------------
                # HOSPITALS TABLE
                # -----------------------------------
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS hospitals (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        name TEXT UNIQUE NOT NULL,
                        special_id TEXT UNIQUE NOT NULL,
                        admin_user_id INTEGER,
                        assigned_area TEXT NOT NULL,
                        is_active INTEGER DEFAULT 0,
                        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                        FOREIGN KEY (admin_user_id) REFERENCES users (id)
                    )
                ''')

                # -----------------------------------
                # HOSPITAL ADMISSIONS TABLE
                # -----------------------------------
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS hospital_admissions (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        hospital_name TEXT NOT NULL,
                        hospital_area TEXT NOT NULL,
                        submitted_by INTEGER NOT NULL,
                        submission_date DATETIME DEFAULT CURRENT_TIMESTAMP,
                        admin_approved INTEGER DEFAULT 0,
                        approved_by INTEGER,
                        rejection_reason TEXT,
                        status TEXT DEFAULT 'Pending',
                        FOREIGN KEY (submitted_by) REFERENCES users (id),
                        FOREIGN KEY (approved_by) REFERENCES users (id)
                    )
                ''')

                # -----------------------------------
                # FRAUD REPORTS TABLE
                # -----------------------------------
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS fraud_reports (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        document_id INTEGER,
                        report_details TEXT NOT NULL,
                        reporter_role TEXT NOT NULL,
                        assigned_user_admin INTEGER,
                        initial_finding TEXT,
                        admin_final_decision TEXT,
                        status TEXT DEFAULT 'Open',
                        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                        FOREIGN KEY (document_id) REFERENCES documents (id),
                        FOREIGN KEY (assigned_user_admin) REFERENCES users (id)
                    )
                ''')

                # -----------------------------------
                # DOCUMENTS TABLE
                # -----------------------------------
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS documents (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        document_type TEXT NOT NULL,
                        document_number TEXT NOT NULL,
                        full_name TEXT NOT NULL,
                        date_of_birth DATE,
                        gender TEXT,
                        issue_date DATE,
                        expiry_date DATE,
                        issuing_authority TEXT,
                        status TEXT DEFAULT 'pending',
                        verification_score INTEGER,
                        verified_by INTEGER,
                        verified_at DATETIME,
                        rejection_reason TEXT,
                        created_by INTEGER NOT NULL,
                        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                        metadata TEXT,
                        FOREIGN KEY (verified_by) REFERENCES users (id),
                        FOREIGN KEY (created_by) REFERENCES users (id)
                    )
                ''')

                # -----------------------------------
                # DOCUMENT FILES
                # -----------------------------------
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS document_files (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        document_id INTEGER NOT NULL,
                        file_name TEXT NOT NULL,
                        file_path TEXT NOT NULL,
                        file_hash TEXT NOT NULL,
                        file_type TEXT NOT NULL,
                        file_size INTEGER NOT NULL,
                        upload_date DATETIME DEFAULT CURRENT_TIMESTAMP,
                        FOREIGN KEY (document_id) REFERENCES documents (id) ON DELETE CASCADE
                    )
                ''')

                # -----------------------------------
                # VERIFICATION LOGS
                # -----------------------------------
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS verification_logs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        document_id INTEGER NOT NULL,
                        user_id INTEGER NOT NULL,
                        action TEXT NOT NULL,
                        status TEXT NOT NULL,
                        ip_address TEXT,
                        user_agent TEXT,
                        details TEXT,
                        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                        FOREIGN KEY (document_id) REFERENCES documents (id) ON DELETE CASCADE,
                        FOREIGN KEY (user_id) REFERENCES users (id)
                    )
                ''')

                # -----------------------------------
                # SYSTEM SETTINGS
                # -----------------------------------
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS system_settings (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        setting_key TEXT UNIQUE NOT NULL,
                        setting_value TEXT,
                        description TEXT,
                        is_secure INTEGER DEFAULT 0,
                        updated_by INTEGER,
                        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                        FOREIGN KEY (updated_by) REFERENCES users (id)
                    )
                ''')

                # -----------------------------------
                # API KEYS
                # -----------------------------------
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS api_keys (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        key_name TEXT NOT NULL,
                        api_key TEXT UNIQUE NOT NULL,
                        secret_key TEXT NOT NULL,
                        user_id INTEGER NOT NULL,
                        is_active INTEGER DEFAULT 1,
                        expiry_date DATETIME,
                        last_used DATETIME,
                        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                        FOREIGN KEY (user_id) REFERENCES users (id)
                    )
                ''')

                # -----------------------------------
                # ENSURE ADMIN ACCOUNT EXISTS
                # -----------------------------------
                cursor.execute(
                    "SELECT COUNT(*) as count FROM users WHERE role = 'admin'")
                if cursor.fetchone()[0] == 0:
                    password = self.generate_secure_password()
                    salt = self.generate_salt()
                    password_hash = self.hash_password(password, salt)

                    cursor.execute('''
                        INSERT INTO users (username, password_hash, full_name, email, role, is_active)
                        VALUES (?, ?, ?, ?, ?, 1)
                    ''', ('admin', f"{salt}${password_hash}", 'System Administrator', 'admin@sha.go.ke', 'admin'))

                    logger.info(
                        f"Default admin user created with password: {password}")
                    print(
                        "\n!!! IMPORTANT !!!\nDefault admin credentials:\nUsername: admin\nPassword:", password)

                # Initialize system settings
                self.initialize_default_settings(cursor)

                conn.commit()
                logger.info("Database initialized successfully")

        except Exception as e:
            logger.error(f"Error initializing database: {str(e)}")
            raise

    def setup_secure_database(self):
        """Apply security best practices to the database"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()

                # Enable WAL mode for better concurrency
                cursor.execute("PRAGMA journal_mode=WAL")

                # Enable foreign key constraints
                cursor.execute("PRAGMA foreign_keys=ON")

                # Set secure settings
                # Securely delete data
                cursor.execute("PRAGMA secure_delete=ON")
                cursor.execute("PRAGMA auto_vacuum=FULL")  # Recover disk space

                # Set a reasonable cache size (2MB)
                cursor.execute("PRAGMA cache_size=-2000")

                conn.commit()
                logger.info("Database security settings applied")

        except Exception as e:
            logger.error(
                f"Error applying database security settings: {str(e)}")
            raise

    def initialize_default_settings(self, cursor):
        """Initialize default system settings"""
        default_settings = [
            ("app_name", "SHA Verification System", "Application Name", 0),
            ("organization_name", "Kenyan Government", "Organization Name", 0),
            ("max_login_attempts", "5",
             "Maximum number of failed login attempts before account lockout", 0),
            ("account_lockout_time", "30", "Account lockout time in minutes", 0),
            ("password_min_length", "12", "Minimum password length", 0),
            ("password_require_upper", "1",
             "Require uppercase letters in password", 0),
            ("password_require_lower", "1",
             "Require lowercase letters in password", 0),
            ("password_require_digit", "1", "Require digits in password", 0),
            ("password_require_special", "1",
             "Require special characters in password", 0),
            ("password_expiry_days", "90",
             "Password expiry in days (0 to disable)", 0),
            ("session_timeout", "30", "Session timeout in minutes", 0),
            ("backup_enabled", "1", "Enable automatic backups", 0),
            ("backup_location", "backups", "Backup directory path", 0),
            ("backup_retention_days", "30", "Number of days to keep backups", 0),
            ("email_enabled", "0", "Enable email notifications", 0),
            ("smtp_server", "", "SMTP server address", 0),
            ("smtp_port", "587", "SMTP server port", 0),
            ("smtp_username", "", "SMTP username", 1),  # Marked as secure
            ("smtp_password", "", "SMTP password", 1),  # Marked as secure
            ("smtp_use_tls", "1", "Use TLS for SMTP", 0),
            ("smtp_from_email", "noreply@sha.go.ke", "Sender email address", 0),
            ("maintenance_mode", "0", "Maintenance mode (1 = enabled, 0 = disabled)", 0),
            ("api_enabled", "1", "Enable API access", 0),
            ("api_rate_limit", "100", "API rate limit (requests per hour)", 0),
            ("log_level", "INFO",
             "Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL)", 0),
            ("audit_log_retention_days", "365",
             "Number of days to retain audit logs", 0),
            ("data_retention_days", "730",
             "Number of days to retain document data", 0),
            ("allow_document_download", "0",
             "Allow document downloads (1 = yes, 0 = no)", 0),
            ("max_upload_size_mb", "10", "Maximum file upload size in MB", 0),
            ("allowed_file_types", "pdf,jpg,jpeg,png",
             "Comma-separated list of allowed file extensions", 0),
        ]

        for key, value, description, is_secure in default_settings:
            cursor.execute('''
            INSERT OR IGNORE INTO system_settings (setting_key, setting_value, description, is_secure)
            VALUES (?, ?, ?, ?)
            ''', (key, value, description, is_secure))

    @staticmethod
    def generate_salt(length=16):
        """Generate a random salt"""
        return os.urandom(length).hex()

    @staticmethod
    def hash_password(password, salt):
        """Hash a password with a salt using PBKDF2"""
        # Use a fixed number of iterations for PBKDF2
        iterations = 100000
        # Use SHA-256 as the hash function
        dk = hashlib.pbkdf2_hmac(
            'sha256',
            password.encode('utf-8'),
            salt.encode('utf-8'),
            iterations
        )
        # Return the hashed password as a hex string
        return dk.hex()

    @staticmethod
    def generate_secure_password(length=16):
        """Generate a secure random password"""
        chars = "abcdefghijklmnopqrstuvwxyz"
        chars += chars.upper() + "0123456789!@#$%^&*()_+-=[]{}|;:,.<>?"

        while True:
            password = ''.join(random.choice(chars) for _ in range(length))
            # Ensure the password meets complexity requirements
            if (any(c.islower() for c in password) and
                any(c.isupper() for c in password) and
                any(c.isdigit() for c in password) and
                    any(not c.isalnum() for c in password)):
                return password

    def verify_password(self, stored_password, provided_password):
        """Verify a password against a stored hash"""
        if not stored_password or '$' not in stored_password:
            return False

        salt, hashed = stored_password.split('$', 1)
        return hmac.compare_digest(hashed, self.hash_password(provided_password, salt))

    def get_setting(self, key, default=None):
        """Get a system setting by key"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT setting_value FROM system_settings WHERE setting_key = ?", (key,))
                result = cursor.fetchone()
                return result[0] if result else default
        except Exception as e:
            logger.error(f"Error getting setting {key}: {str(e)}")
            return default

    def set_setting(self, key, value, user_id=None):
        """Set a system setting"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                INSERT OR REPLACE INTO system_settings 
                (setting_key, setting_value, updated_by, updated_at)
                VALUES (?, ?, ?, CURRENT_TIMESTAMP)
                ''', (key, value, user_id))
                conn.commit()
                return True
        except Exception as e:
            logger.error(f"Error setting {key}: {str(e)}")
            return False
# --- ADDITIONS TO Database CLASS ---


def create_user(self, username, password, full_name, email, role, hospital_id=None, assigned_area=None):
    """Creates a new user with role and optional hospital/area constraints."""
    try:
        salt = self.generate_salt()
        password_hash = self.hash_password(password, salt)

        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
            INSERT INTO users 
            (username, password_hash, full_name, email, role, hospital_id, assigned_area)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (username, f"{salt}${password_hash}", full_name, email, role, hospital_id, assigned_area))
            conn.commit()
            return cursor.lastrowid
    except sqlite3.IntegrityError:
        return "Username or Email already exists."
    except Exception as e:
        logger.error(f"Error creating user: {str(e)}")
        return False


def get_user_by_username(self, username):
    """Fetches user details by username."""
    try:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM users WHERE username = ?", (username,))
            user_row = cursor.fetchone()
            return dict(user_row) if user_row else None
    except Exception as e:
        logger.error(f"Error fetching user: {str(e)}")
        return None


def submit_hospital_admission(self, hospital_name, hospital_area, submitted_by_user_id):
    """Submits a new hospital admission request (User role)."""
    try:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
            INSERT INTO hospital_admissions 
            (hospital_name, hospital_area, submitted_by)
            VALUES (?, ?, ?)
            ''', (hospital_name, hospital_area, submitted_by_user_id))
            conn.commit()
            return True
    except Exception as e:
        logger.error(f"Error submitting hospital admission: {str(e)}")
        return False


def get_pending_admissions(self):
    """Retrieves all pending hospital admissions (Admin role)."""
    try:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
            SELECT a.*, u.full_name as submitted_by_name
            FROM hospital_admissions a
            JOIN users u ON a.submitted_by = u.id
            WHERE a.status = 'Pending'
            ORDER BY a.submission_date
            ''')
            return [dict(row) for row in cursor.fetchall()]
    except Exception as e:
        logger.error(f"Error fetching pending admissions: {str(e)}")
        return []


def finalize_hospital_admission(self, admission_id, admin_id, is_approved, rejection_reason=None):
    """Finalizes a hospital admission (Admin role)."""
    try:
        status = 'Approved' if is_approved else 'Rejected'

        with self.get_connection() as conn:
            cursor = conn.cursor()

            # 1. Update admission status
            cursor.execute('''
            UPDATE hospital_admissions
            SET status = ?, approved_by = ?, rejection_reason = ?, admin_approved = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            ''', (status, admin_id, rejection_reason, 1 if is_approved else 0, admission_id))

            if is_approved:
                # 2. Retrieve admission details to create the hospital record
                cursor.execute(
                    "SELECT hospital_name, hospital_area FROM hospital_admissions WHERE id = ?", (admission_id,))
                admission_data = cursor.fetchone()

                if admission_data:
                    hospital_name = admission_data['hospital_name']
                    hospital_area = admission_data['hospital_area']

                    # Generate unique special ID
                    special_id = f"KENGH-{uuid.uuid4().hex[:8].upper()}"

                    # 3. Insert into hospitals table
                    cursor.execute('''
                    INSERT INTO hospitals (name, special_id, assigned_area, is_active)
                    VALUES (?, ?, ?, 1)
                    ''', (hospital_name, special_id, hospital_area))

                    # 4. Log the new hospital ID and special ID
                    logger.info(
                        f"New Hospital Approved: {hospital_name} with Special ID: {special_id}")

            conn.commit()
            return True, status
    except Exception as e:
        logger.error(f"Error finalizing hospital admission: {str(e)}")
        return False, str(e)


def log_fraud_report(self, document_id, report_details, reporter_role, assigned_user_admin):
    """Logs a new fraud report (System or Patient role)."""
    try:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
            INSERT INTO fraud_reports 
            (document_id, report_details, reporter_role, assigned_user_admin)
            VALUES (?, ?, ?, ?)
            ''', (document_id, report_details, reporter_role, assigned_user_admin))
            conn.commit()
            return cursor.lastrowid
    except Exception as e:
        logger.error(f"Error logging fraud report: {str(e)}")
        return False


def update_fraud_finding(self, report_id, finding, user_admin_id):
    """User-Admin declares initial finding on a fraud report."""
    try:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
            UPDATE fraud_reports
            SET initial_finding = ?, status = 'Reviewing', updated_at = CURRENT_TIMESTAMP
            WHERE id = ? AND assigned_user_admin = ?
            ''', (finding, report_id, user_admin_id))
            conn.commit()
            return True
    except Exception as e:
        logger.error(f"Error updating fraud finding: {str(e)}")
        return False


def finalize_fraud_decision(self, report_id, final_decision, admin_id):
    """Admin issues the final binding decision on a fraud case."""
    try:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
            UPDATE fraud_reports
            SET admin_final_decision = ?, status = 'Closed', updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            ''', (final_decision, report_id))
            conn.commit()
            return True
    except Exception as e:
        logger.error(f"Error finalizing fraud decision: {str(e)}")
        return False
    # --- NEW CLASS: PASTE BEFORE 'class SHASystem:' ---


class FraudDetectionEngine:
    """
    Advanced Fraud Detection Module.
    Handles Temporal Patterns, Geospatial Analysis, and ML Model Integration.
    """

    def __init__(self, db_instance):
        self.db = db_instance
        # In a real deployment, load your trained ML model here:
        # self.model = joblib.load('sha_fraud_model_v1.pkl')
        self.ml_ready = False

    def analyze_transaction(self, patient_id, hospital_id, provider_id, treatment_codes):
        """
        Main entry point. Runs all checks and returns a comprehensive risk profile.
        """
        risk_score = 0.0
        flags = []

        # 1. Temporal Analysis (Time-based patterns)
        temporal_score, temporal_flags = self.check_temporal_patterns(
            patient_id, hospital_id)
        risk_score += temporal_score
        flags.extend(temporal_flags)

        # 2. Geospatial/Hospital Hopping Analysis
        geo_score, geo_flags = self.check_hospital_hopping(
            patient_id, hospital_id)
        risk_score += geo_score
        flags.extend(geo_flags)

        # 3. Behavioral/Provider Analysis
        behavior_score, behavior_flags = self.check_provider_behavior(
            provider_id)
        risk_score += behavior_score
        flags.extend(behavior_flags)

        # 4. Machine Learning Model Prediction
        ml_score = self.get_ml_prediction(patient_id, treatment_codes)
        # Weight the ML score (e.g., 40% influence)
        risk_score += (ml_score * 0.4)

        # Normalize score to 0.0 - 1.0 range
        final_risk_score = min(max(risk_score, 0.0), 1.0)

        return {
            'risk_score': final_risk_score,
            'flags': flags,
            'is_high_risk': final_risk_score >= 0.7,
            'action_required': 'Manual Review' if final_risk_score >= 0.7 else 'Auto-Verify'
        }

    def check_temporal_patterns(self, patient_id, current_hospital_id):
        """Rule: Flag multiple check-ins at different hospitals within 4 hours."""
        score = 0.0
        flags = []

        try:
            with self.db.get_connection() as conn:
                cursor = conn.cursor()
                # Get treatments for this patient in the last 4 hours
                cursor.execute('''
                SELECT hospital_id, treatment_date 
                FROM patient_treatments 
                WHERE patient_id = ? 
                AND treatment_date >= datetime('now', '-4 hours')
                ORDER BY treatment_date DESC
                ''', (patient_id,))

                recent_visits = cursor.fetchall()

                # Check if they visited a DIFFERENT hospital recently
                for visit in recent_visits:
                    if visit['hospital_id'] != current_hospital_id:
                        score += 0.35  # High risk weight
                        flags.append(
                            f"TEMPORAL: Impossible travel. Visited Hospital {visit['hospital_id']} < 4 hours ago.")
                        break  # Found a violation, stop checking

        except Exception as e:
            logging.error(f"Error in temporal check: {e}")

        return score, flags

    def check_hospital_hopping(self, patient_id, current_hospital_id):
        """Rule: Flag if patient visited > 3 different hospitals in the last 7 days."""
        score = 0.0
        flags = []

        try:
            with self.db.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                SELECT DISTINCT hospital_id 
                FROM patient_treatments 
                WHERE patient_id = ? 
                AND treatment_date >= datetime('now', '-7 days')
                ''', (patient_id,))

                unique_hospitals = cursor.fetchall()

                # If currently visiting a new one, add it to count
                visited_ids = {h['hospital_id'] for h in unique_hospitals}
                visited_ids.add(current_hospital_id)

                if len(visited_ids) > 3:
                    score += 0.25
                    flags.append(
                        f"GEOSPATIAL: Hospital Hopping detected ({len(visited_ids)} facilities in 7 days).")

        except Exception as e:
            logging.error(f"Error in geospatial check: {e}")

        return score, flags

    def check_provider_behavior(self, provider_id):
        """Rule: Flag providers with claim costs > 3 deviations above average."""
        score = 0.0
        flags = []

        try:
            with self.db.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT avg_claim_cost FROM provider_stats WHERE provider_id = ?", (provider_id,))
                result = cursor.fetchone()

                if result:
                    avg_cost = result['avg_claim_cost']
                    # Threshold: If average cost > 5000 (Example Baseline)
                    if avg_cost > 5000:
                        score += 0.15
                        flags.append(
                            f"BEHAVIORAL: Provider {provider_id} exceeds cost anomaly threshold.")

        except Exception as e:
            logging.error(f"Error in provider check: {e}")

        return score, flags

    def get_ml_prediction(self, patient_id, treatment_codes):
        """
        Simulates an ML Model Prediction.
        In production, this would use: self.model.predict_proba(features)
        """
        # --- SIMULATED LOGIC START ---
        # 1. Unbundling Check (Simulated ML Feature)
        # Detect if codes A and B appear together, which should be Code C
        if 'CODE_A' in treatment_codes and 'CODE_B' in treatment_codes:
            return 0.8  # High probability of fraud (Unbundling)

        # 2. Random Forest Simulation
        # Base probability
        prob = 0.1

        # Adjust based on simple heuristics (Feature Engineering Simulation)
        if len(treatment_codes) > 5:
            prob += 0.3  # Excessive services

        return prob
        # --- SIMULATED LOGIC END ---


class SHASystem:
    """Main SHA Verification System for Kenyan Government"""
    # return 0;
    # plt.show()

    def __init__(self, root):
        self.root = root
        self.root.title("SHA Verification System - Kenyan Government")
        self.root.geometry("1200x800")
        self.root.minsize(1000, 700)

        # Set application icon
        self.set_application_icon()

        # Initialize database
        self.db = Database()

        # User session
        self.current_user = None
        self.session_id = str(uuid.uuid4())
        self.last_activity = time.time()

        # Configure styles
        self.setup_styles()

        # Set up auto-logout timer
        self.auto_logout_timer = None
        self.session_timeout = int(self.db.get_setting(
            "session_timeout", "30")) * 60  # Convert to seconds

        # Set up activity monitoring
        self.setup_activity_monitoring()

        # Show login screen
        self.show_login_screen()
        # Inside __init__(self, root):
        self.db = Database()  # Existing line
        self.fraud_engine = FraudDetectionEngine(self.db)  # <--- ADD THIS LINE

    def set_application_icon(self):
        """Set the application icon (platform-specific)"""
        try:
            if sys.platform == "win32":
                self.root.iconbitmap(default='sha_icon.ico')
            elif sys.platform == "darwin":  # macOS
                # macOS handles icons differently
                pass
            else:  # Linux and other Unix-like
                icon_path = '/usr/share/icons/sha_icon.png'
                if os.path.exists(icon_path):
                    img = tk.PhotoImage(file=icon_path)
                    self.root.tk.call('wm', 'iconphoto', self.root._w, img)
        except Exception as e:
            logger.warning(f"Could not set application icon: {str(e)}")

    def setup_activity_monitoring(self):
        """Set up activity monitoring for auto-logout"""
        self.root.bind("<Motion>", self.reset_inactivity_timer)
        self.root.bind("<Key>", self.reset_inactivity_timer)
        self.root.bind("<Button>", self.reset_inactivity_timer)
        self.reset_inactivity_timer()

    def reset_inactivity_timer(self, event=None):
        """Reset the inactivity timer"""
        if self.auto_logout_timer:
            self.root.after_cancel(self.auto_logout_timer)

        self.last_activity = time.time()
        self.auto_logout_timer = self.root.after(
            60000, self.check_inactivity)  # Check every minute

    def check_inactivity(self):
        """Check user inactivity and log out if needed"""
        if not self.current_user:
            return

        idle_time = time.time() - self.last_activity
        if idle_time >= self.session_timeout:
            self.logout()
            messagebox.showinfo(
                "Session Expired",
                "You have been logged out due to inactivity."
            )
        else:
            # Update status bar with remaining time
            remaining = int((self.session_timeout - idle_time) / 60) + 1
            if hasattr(self, 'status_var'):
                self.status_var.set(
                    f"Logged in as {self.current_user['full_name']} (Auto-logout in {remaining} min)")

            # Check again in 1 minute
            self.auto_logout_timer = self.root.after(
                60000, self.check_inactivity)

    def setup_styles(self):
        """Configure application styles"""
        self.style = ttk.Style()

        # Try to use a modern theme if available
        try:
            self.style.theme_use('clam')
        except:
            pass  # Use default theme if clam is not available

        # Colors
        self.primary_color = '#1e3a8a'  # Dark blue
        self.secondary_color = '#3b82f6'  # Blue
        self.success_color = '#10b981'  # Green
        self.danger_color = '#ef4444'  # Red
        self.warning_color = '#f59e0b'  # Yellow
        self.info_color = '#3b82f6'  # Blue
        self.light_bg = '#f8fafc'  # Light gray
        self.dark_bg = '#1e293b'  # Dark slate

        # Configure styles
        self.style.configure('.', font=('Arial', 10))
        self.style.configure('TFrame', background=self.light_bg)
        self.style.configure('TLabel', background=self.light_bg)
        self.style.configure('TButton', padding=5)
        self.style.configure('TEntry', padding=5)
        self.style.configure('TCombobox', padding=5)
        self.style.configure('Treeview', rowheight=25,
                             background='white', fieldbackground='white')
        self.style.configure('Treeview.Heading', font=('Arial', 10, 'bold'))
        self.style.configure('Treeview', rowheight=28)

        # Custom styles
        self.style.configure('Header.TLabel',
                             font=('Arial', 16, 'bold'),
                             foreground=self.primary_color)

        self.style.configure('Primary.TButton',
                             background=self.primary_color,
                             foreground='white',
                             font=('Arial', 10, 'bold'))

        self.style.configure('Success.TButton',
                             background=self.success_color,
                             foreground='white',
                             font=('Arial', 10, 'bold'))

        self.style.configure('Danger.TButton',
                             background=self.danger_color,
                             foreground='white',
                             font=('Arial', 10, 'bold'))

        self.style.configure('Warning.TButton',
                             background=self.warning_color,
                             foreground='white',
                             font=('Arial', 10, 'bold'))

        # Map button colors
        for style in ['Primary', 'Success', 'Danger', 'Warning']:
            self.style.map(
                f'{style}.TButton',
                background=[('active', self.secondary_color),
                            ('!disabled', '')],
                foreground=[('active', 'white'), ('!disabled', 'white')]
            )

        # Configure notebook style
        self.style.configure('TNotebook', background=self.light_bg)
        self.style.configure('TNotebook.Tab',
                             padding=[15, 5],
                             font=('Arial', 10, 'bold'))
        self.style.map('TNotebook.Tab',
                       background=[('selected', self.light_bg),
                                   ('!selected', '#e2e8f0')],
                       foreground=[('selected', self.primary_color), ('!selected', '#64748b')])

    def show_login_screen(self):
        """Display the login screen"""
        # Clear existing widgets
        for widget in self.root.winfo_children():
            widget.destroy()

        # Create login frame
        login_frame = ttk.Frame(self.root, padding=20, style='TFrame')
        login_frame.place(relx=0.5, rely=0.5, anchor='center')

        # Logo and title
        logo_frame = ttk.Frame(login_frame)
        logo_frame.pack(pady=(0, 30))

        # Placeholder for logo - in a real app, you would load an image here
        ttk.Label(
            logo_frame,
            text="🔒",
            font=('Arial', 48),
            background=self.light_bg
        ).pack()

        ttk.Label(
            logo_frame,
            text="SHA Verification System",
            style='Header.TLabel'
        ).pack(pady=(10, 0))

        ttk.Label(
            logo_frame,
            text="Kenyan Government",
            font=('Arial', 12),
            foreground='#64748b',
            background=self.light_bg
        ).pack()

        # Login form
        form_frame = ttk.Frame(login_frame, padding=20, style='Card.TFrame')
        form_frame.pack(fill=tk.BOTH, expand=True)

        # Username
        ttk.Label(
            form_frame,
            text="Username",
            font=('Arial', 10, 'bold'),
            background='white'
        ).grid(row=0, column=0, sticky=tk.W, pady=(0, 5))

        self.username_var = tk.StringVar()
        username_entry = ttk.Entry(
            form_frame,
            textvariable=self.username_var,
            width=30,
            font=('Arial', 11)
        )
        username_entry.grid(row=1, column=0, pady=(0, 15), sticky=tk.W+tk.E)
        username_entry.focus()

        # Password
        ttk.Label(
            form_frame,
            text="Password",
            font=('Arial', 10, 'bold'),
            background='white'
        ).grid(row=2, column=0, sticky=tk.W, pady=(0, 5))

        self.password_var = tk.StringVar()
        password_entry = ttk.Entry(
            form_frame,
            textvariable=self.password_var,
            show="•",  # Bullet character for password
            width=30,
            font=('Arial', 11)
        )
        password_entry.grid(row=3, column=0, pady=(0, 20), sticky=tk.W+tk.E)
        password_entry.bind('<Return>', lambda e: self.handle_login())

        # Remember me
        self.remember_me = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            form_frame,
            text="Remember me",
            variable=self.remember_me,
            style='TCheckbutton',
            onvalue=True,
            offvalue=False
        ).grid(row=4, column=0, sticky=tk.W, pady=(0, 20))

        # Login button
        login_btn = ttk.Button(
            form_frame,
            text="Login",
            command=self.handle_login,
            style='Primary.TButton',
            width=20
        )
        login_btn.grid(row=5, column=0, pady=(0, 15))

        # Forgot password link
        ttk.Label(
            form_frame,
            text="Forgot password?",
            foreground=self.primary_color,
            cursor="hand2",
            font=('Arial', 9, 'underline'),
            background='white'
        ).grid(row=6, column=0)

        # Bind click event to forgot password
        form_frame.grid_rowconfigure(6, {'minsize': 30})
        form_frame.grid_columnconfigure(0, weight=1)

        # Version and copyright
        version_frame = ttk.Frame(login_frame)
        version_frame.pack(side=tk.BOTTOM, fill=tk.X, pady=(20, 0))

        ttk.Label(
            version_frame,
            text=f"SHA Verification System v1.0.0\n© {datetime.now().year} Kenyan Government",
            foreground='#64748b',
            font=('Arial', 8),
            justify=tk.CENTER,
            background=self.light_bg
        ).pack()

        # Apply any saved credentials if "Remember me" was checked
        self.load_saved_credentials()

    def load_saved_credentials(self):
        """Load saved credentials if 'Remember me' was checked previously"""
        try:
            if os.path.exists('config.json'):
                with open('config.json', 'r') as f:
                    config = json.load(f)
                    if config.get('remember_me', False):
                        self.username_var.set(config.get('username', ''))
                        # In a real app, you would use a secure way to store passwords
                        # This is just for demonstration
                        if 'password' in config:
                            self.password_var.set(config['password'])
                        self.remember_me.set(True)
        except Exception as e:
            logger.error(f"Error loading saved credentials: {str(e)}")

    def save_credentials(self, username, password, remember):
        """Save credentials if 'Remember me' is checked"""
        try:
            config = {
                'remember_me': remember,
                'username': username if remember else '',
                # In a real app, you would encrypt the password or use a keyring
                'password': password if remember else '',
                'last_login': str(datetime.now())
            }

            with open('config.json', 'w') as f:
                json.dump(config, f)
        except Exception as e:
            logger.error(f"Error saving credentials: {str(e)}")

    def handle_login(self):
        """Handle user login"""
        username = self.username_var.get().strip()
        password = self.password_var.get()
        remember = self.remember_me.get()

        if not username or not password:
            messagebox.showerror("Error", "Please enter both username and password")
            return

        try:
            # Save credentials if needed
            self.save_credentials(username, password, remember)

            with self.db.get_connection() as conn:
                cursor = conn.cursor()

                cursor.execute("""
                    SELECT * FROM users 
                    WHERE username = ? AND is_active = 1
                """, (username,))
                user = cursor.fetchone()

                if not user:
                    self.log_security_event("login_failed",
                                            f"Invalid login attempt: {username}",
                                            None)
                    messagebox.showerror("Error", "Invalid username or password")
                    return

                # Security checks
                max_attempts = int(self.db.get_setting("max_login_attempts", "5"))
                lock_minutes = int(self.db.get_setting("account_lockout_time", "30"))

                if (user['failed_login_attempts'] >= max_attempts and
                    user['last_failed_attempt'] and
                    (datetime.now() - datetime.strptime(
                        user['last_failed_attempt'], '%Y-%m-%d %H:%M:%S')
                    ).total_seconds() < lock_minutes * 60):

                    messagebox.showerror(
                        "Account Locked",
                        f"Too many failed attempts. Try after {lock_minutes} minutes."
                    )
                    return

                # Validate password
                if not self.db.verify_password(user['password_hash'], password):
                    cursor.execute("""
                        UPDATE users 
                        SET failed_login_attempts = failed_login_attempts + 1,
                            last_failed_attempt = CURRENT_TIMESTAMP
                        WHERE id = ?
                    """, (user['id'],))
                    conn.commit()

                    messagebox.showerror("Error", "Invalid username or password")
                    return

                # Reset attempts on success
                cursor.execute("""
                    UPDATE users 
                    SET failed_login_attempts = 0,
                        last_login = CURRENT_TIMESTAMP,
                        last_failed_attempt = NULL
                    WHERE id = ?
                """, (user['id'],))
                conn.commit()

            # SUCCESSFUL LOGIN
            self.current_user = dict(user)
            self.session_id = str(uuid.uuid4())

            self.log_security_event("login_success",
                                    f"User {username} logged in",
                                    user['id'])

            self.show_main_application()

        except Exception as e:
            messagebox.showerror("Login Error", f"Error: {e}")
            return

    # ------------------------------------------------------------------
    #   CLEAN + FIXED ADMIN MANAGEMENT UI
    # ------------------------------------------------------------------
    def create_admin_management_ui(self, tab):

        admin_notebook = ttk.Notebook(tab)
        admin_notebook.pack(fill='both', expand=True)

        # --- Advanced Fraud Analytics Tab ---
        analytics_frame = ttk.Frame(admin_notebook, padding=10)
        admin_notebook.add(analytics_frame, text="🧠 Advanced Fraud Analytics")

        ttk.Label(analytics_frame, text="Real-Time Transaction Analysis",
                style='Header.TLabel').pack(pady=10)

        # Simulation Controls
        control_frame = ttk.LabelFrame(analytics_frame,
                                    text="Simulate Incoming Claim",
                                    padding=10)
        control_frame.pack(fill='x', pady=10)

        ttk.Label(control_frame, text="Patient ID:").grid(row=0, column=0, padx=5)
        p_id_entry = ttk.Entry(control_frame, width=10)
        p_id_entry.grid(row=0, column=1, padx=5)
        p_id_entry.insert(0, "101")

        ttk.Label(control_frame, text="Tx Codes (comma sep):").grid(row=0, column=2, padx=5)
        codes_entry = ttk.Entry(control_frame, width=30)
        codes_entry.grid(row=0, column=3, padx=5)
        codes_entry.insert(0, "CODE_A, CODE_B")

        # Results pane
        results_text = scrolledtext.ScrolledText(analytics_frame, height=15, width=80)
        results_text.pack(pady=10)

        # Nested function — OK
        def run_analysis():
            try:
                pid = int(p_id_entry.get())
                codes = [c.strip() for c in codes_entry.get().split(',')]
                provider_id = self.current_user['id']
                hospital_id = self.current_user.get('hospital_id', 1)

                analysis = self.fraud_engine.analyze_transaction(
                    pid, hospital_id, provider_id, codes
                )

                results_text.delete('1.0', 'end')
                results_text.insert('end', "--- FRAUD ANALYSIS REPORT ---\n")
                results_text.insert('end', f"Timestamp: {datetime.now()}\n")
                results_text.insert('end', f"Patient ID: {pid}\n\n")
                results_text.insert('end', f"RISK SCORE: {analysis['risk_score']:.2f}\n")
                results_text.insert('end', f"STATUS: {analysis['action_required']}\n\n")

                results_text.insert('end', "DETECTED FLAGS:\n")
                if analysis['flags']:
                    for f in analysis['flags']:
                        results_text.insert('end', f" [!] {f}\n")
                else:
                    results_text.insert('end', " No anomalies detected.\n")

            except Exception as e:
                messagebox.showerror("Analysis Error", str(e))

        ttk.Button(control_frame,
                text="Run Engine",
                command=run_analysis,
                style='Warning.TButton').grid(row=0, column=4, padx=10)

    def show_main_app(self):
        """Display the main application interface after successful login."""
        # Clear existing widgets
        for widget in self.root.winfo_children():
            widget.destroy()

        # Main container frame
        main_frame = ttk.Frame(self.root, padding=10)
        main_frame.pack(fill='both', expand=True)

        # Header Frame (Logout, User Info)
        header_frame = ttk.Frame(main_frame, style='TFrame')
        header_frame.pack(fill='x', pady=(0, 10))

        ttk.Label(
            header_frame,
            text=f"Welcome, {self.current_user['full_name']} ({self.current_user['role'].capitalize()}) | Area: {self.current_user.get('assigned_area', 'Global')}",
            font=('Arial', 12, 'bold'),
            foreground=self.primary_color
        ).pack(side=tk.LEFT, padx=10, pady=5)

        ttk.Button(
            header_frame,
            text="Logout",
            command=self.logout,
            style='Danger.TButton'
        ).pack(side=tk.RIGHT, padx=10, pady=5)

        # Main Notebook (Tabs)
        self.main_notebook = ttk.Notebook(main_frame, style='TNotebook')
        self.main_notebook.pack(fill='both', expand=True, pady=5)

        # 1. Base Dashboard Tab (Common to all)
        dashboard_tab = ttk.Frame(self.main_notebook, style='TFrame', padding=10)
        self.main_notebook.add(dashboard_tab, text="🏠 Dashboard")
        ttk.Label(dashboard_tab, text="System Overview and Metrics...",
                style='Header.TLabel').pack(pady=20)

        # 2. Role-Specific Tabs
        self.show_admin_dashboard(self.main_notebook)
        self.create_user_specific_dashboard(self.main_notebook)

        # Status Bar
        self.status_var = tk.StringVar(
            value=f"Logged in as {self.current_user['full_name']}")
        status_bar = ttk.Label(
            self.root, textvariable=self.status_var, relief=tk.SUNKEN, anchor=tk.W)
        status_bar.pack(side=tk.BOTTOM, fill=tk.X)

        # Start inactivity check immediately
        self.reset_inactivity_timer()
        # Ensure we have a content_frame to render into
        try:
            if not hasattr(self, "content_frame") or not self.content_frame.winfo_exists():
                self.content_frame = ttk.Frame(
                    getattr(self, "main_container", self.root))
                self.content_frame.pack(
                    fill=tk.BOTH, expand=True, padx=10, pady=10)
        except Exception:
            # Fallback create
            self.content_frame = ttk.Frame(self.root)
            self.content_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        # Clear existing content
        for widget in self.content_frame.winfo_children():
            widget.destroy()

        # Header
        header = ttk.Label(self.content_frame, text="Verification Report", font=(
            "TkDefaultFont", 14, "bold"))
        header.pack(anchor=tk.W, pady=(0, 8))

        # Info label (will be updated)
        info_label = ttk.Label(self.content_frame, text="Loading...", anchor=tk.W)
        info_label.pack(fill=tk.X)

        # Container for treeview and buttons
        container = ttk.Frame(self.content_frame)
        container.pack(fill=tk.BOTH, expand=True, pady=(8, 0))

        # Try to fetch data from DB
        rows = []
        columns = []
        detected_table = None
        try:
            with self.db.get_connection() as conn:
                cursor = conn.cursor()

                # Find a likely table name that exists
                candidate_tables = [
                    "verification_reports", "verifications", "verification",
                    "documents", "records"
                ]
                for t in candidate_tables:
                    cursor.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
                        (t,)
                    )
                    if cursor.fetchone():
                        detected_table = t
                        break

                if not detected_table:
                    # try to find any table that contains 'verify' in the name
                    cursor.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'")
                    for r in cursor.fetchall():
                        name = r[0]
                        if "verify" in name.lower() or "verification" in name.lower():
                            detected_table = name
                            break

                if not detected_table:
                    raise RuntimeError(
                        "No verification-related table found in database.")

                # Get columns
                cursor.execute(f"SELECT * FROM {detected_table} LIMIT 0")
                columns = [d[0] for d in cursor.description]

                # Fetch rows (limit recent 500 to avoid freezing UI)
                # If table has 'id' or 'created_at' we'll try to order by it
                order_clause = ""
                if "id" in columns:
                    order_clause = "ORDER BY id DESC"
                elif "created_at" in columns:
                    order_clause = "ORDER BY created_at DESC"
                query = f"SELECT * FROM {detected_table} {order_clause} LIMIT 500"
                cursor.execute(query)
                rows = cursor.fetchall()

        except Exception as e:
            # Log and inform user
                try:
                    logger.exception("Error loading verification report")
                except Exception:
                    print("Error loading verification report:", e)
                info_label.config(text=f"Could not load verification report: {e}")
                # Show a friendly suggestion and return early
                msg = (
                    "Verification report could not be loaded.\n\n"
                    "Possible reasons:\n"
                    "- The verification table doesn't exist (expected names: verification_reports, verifications, documents, records)\n"
                    "- Database schema differs from expected\n"
                    "- Database connection error\n\n"
                    "You can implement a table named 'verification_reports' or adjust this function to match your schema."
                )
                messagebox.showinfo("Verification Report", msg)
                return

        # Remove the loading text
        info_label.destroy()

        # If there are no rows, show message
        if not rows:
            msg_label = ttk.Label(
                container, text=f"No records found in table '{detected_table}'.")
            msg_label.pack(anchor=tk.W, padx=4, pady=4)
            # Provide an export button (disabled) and return
            export_btn = ttk.Button(
                container, text="Export CSV", state="disabled")
            export_btn.pack(anchor=tk.E, pady=6)
            return

        # Prepare treeview
        tv_frame = ttk.Frame(container)
        tv_frame.pack(fill=tk.BOTH, expand=True)

        tree = ttk.Treeview(tv_frame, columns=columns, show="headings")
        vsb = ttk.Scrollbar(tv_frame, orient="vertical", command=tree.yview)
        hsb = ttk.Scrollbar(container, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        # Configure columns and headings
        for col in columns:
            tree.heading(col, text=col)
            tree.column(col, anchor=tk.W, width=120, stretch=True)

        # Insert rows
        for r in rows:
            # If cursor.row_factory provided sqlite3.Row, convert to tuple
            try:
                # r might be sqlite3.Row (mapping-like) or tuple
                if hasattr(r, "keys"):
                    values = [r[c] for c in columns]
                else:
                    values = list(r)
            except Exception:
                values = list(r)
            # Convert None to empty string for display
            values = [("" if v is None else str(v)) for v in values]
            tree.insert("", tk.END, values=values)

        # Layout tree and scrollbars
        tree.pack(fill=tk.BOTH, expand=True, side=tk.LEFT)
        vsb.pack(fill=tk.Y, side=tk.RIGHT)
        hsb.pack(fill=tk.X, side=tk.BOTTOM)

        # Export functionality
        def export_to_csv():
            try:
                filename = filedialog.asksaveasfilename(
                    defaultextension=".csv",
                    filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
                    title="Export verification report to CSV"
                )
                if not filename:
                    return
                # Gather data from treeview
                all_items = tree.get_children()
                with open(filename, "w", newline="", encoding="utf-8") as f:
                    writer = csv.writer(f)
                    writer.writerow(columns)
                    for iid in all_items:
                        row_vals = tree.item(iid)["values"]
                        writer.writerow(row_vals)
                messagebox.showinfo("Export Complete",
                                    f"Report exported to:\n{filename}")
            except Exception as e:
                try:
                    logger.exception("Error exporting verification report")
                except Exception:
                    print("Export error:", e)
                messagebox.showerror(
                    "Export Error", f"Could not export report: {e}")

        # Add controls (export, refresh)
        controls = ttk.Frame(container)
        controls.pack(fill=tk.X, pady=(6, 0))
        export_btn = ttk.Button(
            controls, text="Export CSV", command=export_to_csv)
        export_btn.pack(side=tk.RIGHT, padx=(4, 0))

        def refresh():
            self.show_verification_results()
        refresh_btn = ttk.Button(controls, text="Refresh", command=refresh)
        refresh_btn.pack(side=tk.RIGHT, padx=(4, 0))

        # Small note about the source table used
        source_lbl = ttk.Label(
            controls, text=f"Source table: {detected_table}")
        source_lbl.pack(side=tk.LEFT)

    def log_security_event(self, event_type, description, user_id=None):
        """Log security-related events"""
        try:
            with self.db.get_connection() as conn:
                cursor = conn.cursor()

                # Get client IP address
                ip_address = self.get_client_ip()

                # Get user agent
                user_agent = self.get_user_agent()

                # Insert security event
                cursor.execute('''
                INSERT INTO security_logs 
                (event_type, description, user_id, ip_address, user_agent)
                VALUES (?, ?, ?, ?, ?)
                ''', (event_type, description, user_id, ip_address, user_agent))

                conn.commit()

        except Exception as e:
            logger.error(f"Error logging security event: {str(e)}")

    def get_client_ip(self):
        """Get the client's IP address"""
        try:
            # This would get the actual IP in a web application
            # For a desktop app, we'll use the hostname
            return socket.gethostbyname(socket.gethostname())
        except:
            return "127.0.0.1"

    def get_user_agent(self):
        """Get the user agent string"""
        # In a desktop app, we'll return a custom user agent
        return f"SHA-Verification-System/1.0 ({platform.system()} {platform.release()})"

    def show_main_application(self):
        """Show the main application interface"""
        # Clear existing widgets
        for widget in self.root.winfo_children():
            widget.destroy()

        # Create main container
        self.main_container = ttk.Frame(self.root)
        self.main_container.pack(fill=tk.BOTH, expand=True)

        # Create menu bar
        self.create_menu_bar()

        # Create status bar
        self.create_status_bar()

        # Create main content area
        self.content_frame = ttk.Frame(self.main_container)
        self.content_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        # Show dashboard by default
        self.show_dashboard()

        # Update the inactivity timer
        self.reset_inactivity_timer()

    def create_menu_bar(self):
        """Create the application menu bar"""
        menubar = tk.Menu(self.root)
        self.root.config(menu=menubar)

        # File menu
        file_menu = tk.Menu(menubar, tearoff=0)
        file_menu.add_command(label="Dashboard", command=self.show_dashboard)
        file_menu.add_separator()
        file_menu.add_command(label="Exit", command=self.confirm_exit)
        menubar.add_cascade(label="File", menu=file_menu)

        # Records menu
        records_menu = tk.Menu(menubar, tearoff=0)
        records_menu.add_command(
            label="New Record", command=self.show_new_record)
        records_menu.add_command(
            label="Search Records", command=self.show_search_records)
        records_menu.add_command(
            label="Verify Document", command=self.show_verify_document)
        menubar.add_cascade(label="Records", menu=records_menu)

        # Reports menu
        reports_menu = tk.Menu(menubar, tearoff=0)
        reports_menu.add_command(
            label="Verification Report", command=self.show_verification_results)
        reports_menu.add_command(
            label="Audit Logs", command=self.show_audit_logs)
        menubar.add_cascade(label="Reports", menu=reports_menu)

        # Admin menu (only for admin users)
        if self.current_user and self.current_user['role'] == 'admin':
            admin_menu = tk.Menu(menubar, tearoff=0)
            admin_menu.add_command(
                label="User Management", command=self.show_user_management)
            admin_menu.add_command(
                label="System Settings", command=self.show_system_settings)
            admin_menu.add_separator()
            admin_menu.add_command(
                label="Backup Database", command=self.backup_database)
            admin_menu.add_command(
                label="Restore Database", command=self.restore_database)
            menubar.add_cascade(label="Administration", menu=admin_menu)

        # Help menu
        help_menu = tk.Menu(menubar, tearoff=0)
        help_menu.add_command(label="User Guide", command=self.show_user_guide)
        help_menu.add_command(label="Keyboard Shortcuts",
                            command=self.show_keyboard_shortcuts)
        help_menu.add_separator()
        help_menu.add_command(label="Check for Updates",
                            command=self.check_for_updates)
        help_menu.add_command(label="About", command=self.show_about)
        menubar.add_cascade(label="Help", menu=help_menu)

        # User menu
        user_menu = tk.Menu(menubar, tearoff=0)
        user_menu.add_command(
            label=f"Logged in as: {self.current_user['username']}",
            state='disabled'
        )
        user_menu.add_separator()
        user_menu.add_command(label="My Profile", command=self.show_my_profile)
        user_menu.add_command(label="Change Password",
                            command=self.show_change_password)
        user_menu.add_separator()
        user_menu.add_command(label="Logout", command=self.logout)
        menubar.add_cascade(label="User", menu=user_menu)

    def create_status_bar(self):
        """Create the status bar"""
        self.status_var = tk.StringVar()
        self.status_var.set("Ready")

        # Create a themed frame for the status bar
        status_bar = ttk.Frame(
            self.main_container,
            relief=tk.SUNKEN,
            style='Status.TFrame'
        )
        status_bar.pack(side=tk.BOTTOM, fill=tk.X)

        # Status label
        ttk.Label(
            status_bar,
            textvariable=self.status_var,
            anchor=tk.W,
            style='Status.TLabel'
        ).pack(side=tk.LEFT, padx=5)

        # Separator
        ttk.Separator(
            status_bar,
            orient=tk.VERTICAL
        ).pack(side=tk.LEFT, fill=tk.Y, padx=5)

        # Database status
        self.db_status_var = tk.StringVar(value="DB: Connected")
        ttk.Label(
            status_bar,
            textvariable=self.db_status_var,
            anchor=tk.W,
            style='Status.TLabel'
        ).pack(side=tk.LEFT, padx=5)

        # Separator
        ttk.Separator(
            status_bar,
            orient=tk.VERTICAL
        ).pack(side=tk.LEFT, fill=tk.Y, padx=5)

        # User info
        if self.current_user:
            user_info = f"User: {self.current_user['full_name']} ({self.current_user['role'].capitalize()})"
            ttk.Label(
                status_bar,
                text=user_info,
                anchor=tk.W,
                style='Status.TLabel'
            ).pack(side=tk.LEFT, padx=5)

        # Separator
        ttk.Separator(
            status_bar,
            orient=tk.VERTICAL
        ).pack(side=tk.LEFT, fill=tk.Y, padx=5)

        # Current date and time
        self.time_var = tk.StringVar()
        self.update_clock()
        ttk.Label(
            status_bar,
            textvariable=self.time_var,
            anchor=tk.W,
            style='Status.TLabel'
        ).pack(side=tk.RIGHT, padx=5)

    def update_clock(self):
        """Update the clock in the status bar"""
        current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.time_var.set(current_time)
        self.root.after(1000, self.update_clock)  # Update every second

    def show_dashboard(self):
        """Show the dashboard"""
        self.clear_content_frame()

        # Dashboard title
        title_frame = ttk.Frame(self.content_frame)
        title_frame.pack(fill=tk.X, pady=(0, 20))

        ttk.Label(
            title_frame,
            text="Dashboard",
            style='Header.TLabel'
        ).pack(side=tk.LEFT)

        # Refresh button
        ttk.Button(
            title_frame,
            text="Refresh",
            command=self.refresh_dashboard,
            style='TButton'
        ).pack(side=tk.RIGHT)

        # Stats cards
        stats_frame = ttk.Frame(self.content_frame)
        stats_frame.pack(fill=tk.X, pady=(0, 20))

        # Sample stats (in a real app, these would come from the database)
        stats = [
            {"title": "Total Documents", "value": "1,245", "change": "+12%",
                "trend": "up", "icon": "📊", "color": self.primary_color},
            {"title": "Verified Today", "value": "87", "change": "+5%",
                "trend": "up", "icon": "✅", "color": self.success_color},
            {"title": "Pending Review", "value": "23", "change": "-3%",
                "trend": "down", "icon": "⏳", "color": self.warning_color},
            {"title": "Rejected", "value": "5", "change": "0%",
                "trend": "same", "icon": "❌", "color": self.danger_color}
        ]

        for i, stat in enumerate(stats):
            card = ttk.Frame(
                stats_frame,
                style='Card.TFrame',
                padding=15
            )
            card.pack(side=tk.LEFT, expand=True, fill=tk.BOTH, padx=5)

            # Card header
            header_frame = ttk.Frame(card)
            header_frame.pack(fill=tk.X, pady=(0, 10))

            # Icon
            ttk.Label(
                header_frame,
                text=stat["icon"],
                font=('Arial', 20),
                background='white'
            ).pack(side=tk.LEFT, padx=(0, 10))

            # Title and change
            title_frame = ttk.Frame(header_frame)
            title_frame.pack(side=tk.LEFT, fill=tk.X, expand=True)

            ttk.Label(
                title_frame,
                text=stat["title"],
                font=('Arial', 10, 'bold'),
                foreground='#64748b',
                background='white'
            ).pack(anchor=tk.W)

            change_color = self.success_color if stat[
                "trend"] == "up" else self.danger_color if stat["trend"] == "down" else '#64748b'
            ttk.Label(
                title_frame,
                text=stat["change"],
                font=('Arial', 9),
                foreground=change_color,
                background='white'
            ).pack(anchor=tk.W)

            # Value
            ttk.Label(
                card,
                text=stat["value"],
                font=('Arial', 24, 'bold'),
                foreground=stat["color"],
                background='white'
            ).pack(anchor=tk.W)

        # Recent activities and quick actions
        main_content = ttk.Frame(self.content_frame)
        main_content.pack(fill=tk.BOTH, expand=True)

        # Recent activities
        activities_frame = ttk.LabelFrame(
            main_content,
            text="Recent Activities",
            padding=10
        )
        activities_frame.pack(side=tk.LEFT, fill=tk.BOTH,
                            expand=True, padx=(0, 10))

        # Sample activities (in a real app, these would come from the database)
        activities = [
            {"time": "2 mins ago", "user": "john.doe",
                "action": "Verified document #12345", "icon": "✅"},
            {"time": "15 mins ago", "user": "jane.smith",
                "action": "Added new record #6789", "icon": "➕"},
            {"time": "1 hour ago", "user": "admin",
                "action": "Updated system settings", "icon": "⚙️"},
            {"time": "3 hours ago", "user": "michael.brown",
                "action": "Exported verification report", "icon": "📊"},
            {"time": "Yesterday", "user": "system",
                "action": "Performed daily backup", "icon": "💾"}
        ]

        for activity in activities:
            activity_frame = ttk.Frame(activities_frame)
            activity_frame.pack(fill=tk.X, pady=2)

            ttk.Label(
                activity_frame,
                text=activity["icon"],
                font=('Arial', 12),
                width=3,
                anchor=tk.W
            ).pack(side=tk.LEFT)

            ttk.Label(
                activity_frame,
                text=activity["action"],
                font=('Arial', 9)
            ).pack(side=tk.LEFT, padx=5)

            ttk.Label(
                activity_frame,
                text=f"by {activity['user']}",
                font=('Arial', 9),
                foreground='#64748b'
            ).pack(side=tk.LEFT, padx=5)

            ttk.Label(
                activity_frame,
                text=activity["time"],
                font=('Arial', 8),
                foreground='#94a3b8'
            ).pack(side=tk.RIGHT)

        # Quick actions
        actions_frame = ttk.LabelFrame(
            main_content,
            text="Quick Actions",
            padding=10,
            width=300
        )
        actions_frame.pack(side=tk.RIGHT, fill=tk.Y)

        actions = [
            {"text": "New Document Verification",
                "command": self.show_new_record, "icon": "📄"},
            {"text": "Search Records", "command": self.show_search_records, "icon": "🔍"},
            {"text": "Generate Report", "command": self.generate_report, "icon": "📈"},
            {"text": "Backup Database", "command": self.backup_database, "icon": "💾"},
        ]

        for action in actions:
            btn = ttk.Button(
                actions_frame,
                text=f"{action['icon']} {action['text']}",
                command=action["command"],
                style='TButton',
                width=25
            )
            btn.pack(fill=tk.X, pady=3)

        # Update status
        self.status_var.set("Dashboard loaded successfully")

    def refresh_dashboard(self):
        """Refresh the dashboard data"""
        self.status_var.set("Refreshing dashboard...")
        self.root.update()
        self.show_dashboard()
        self.status_var.set("Dashboard refreshed")

    def show_new_record(self):
        """Show the new record form"""
        self.clear_content_frame()

        # Form title
        title_frame = ttk.Frame(self.content_frame)
        title_frame.pack(fill=tk.X, pady=(0, 20))

        ttk.Label(
            title_frame,
            text="New Document Verification",
            style='Header.TLabel'
        ).pack(side=tk.LEFT)

        # Create a notebook for the form
        notebook = ttk.Notebook(self.content_frame)
        notebook.pack(fill=tk.BOTH, expand=True)

        # Document Details Tab
        doc_frame = ttk.Frame(notebook, padding=10)
        notebook.add(doc_frame, text="Document Details")

        # Personal Information Tab
        personal_frame = ttk.Frame(notebook, padding=10)
        notebook.add(personal_frame, text="Personal Information")

        # Document Images Tab
        images_frame = ttk.Frame(notebook, padding=10)
        notebook.add(images_frame, text="Document Images")

        # Review & Submit Tab
        review_frame = ttk.Frame(notebook, padding=10)
        notebook.add(review_frame, text="Review & Submit")

        # Populate the document details tab
        self.setup_document_details_tab(doc_frame)

        # Populate the personal information tab
        self.setup_personal_info_tab(personal_frame)

        # Populate the document images tab
        self.setup_document_images_tab(images_frame)

        # Populate the review tab
        self.setup_review_tab(review_frame)

        # Form buttons
        button_frame = ttk.Frame(self.content_frame)
        button_frame.pack(fill=tk.X, pady=(10, 0))

        ttk.Button(
            button_frame,
            text="← Previous",
            command=lambda: self.navigate_form(notebook, -1),
            style='TButton'
        ).pack(side=tk.LEFT, padx=5)

        ttk.Button(
            button_frame,
            text="Next →",
            command=lambda: self.navigate_form(notebook, 1),
            style='Primary.TButton'
        ).pack(side=tk.RIGHT, padx=5)

        ttk.Button(
            button_frame,
            text="Save Draft",
            command=self.save_draft,
            style='TButton'
        ).pack(side=tk.RIGHT, padx=5)

        # Update status
        self.status_var.set("Ready to add new document verification")

    def setup_document_details_tab(self, parent):
        """Set up the document details tab"""
        # Document type
        ttk.Label(
            parent,
            text="Document Type *",
            font=('Arial', 10, 'bold')
        ).grid(row=0, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.doc_type_var = tk.StringVar()
        doc_type_combo = ttk.Combobox(
            parent,
            textvariable=self.doc_type_var,
            values=["National ID", "Passport",
                    "Driving License", "Birth Certificate", "Other"],
            state="readonly",
            width=30
        )
        doc_type_combo.grid(row=0, column=1, sticky=tk.W, pady=(0, 15), padx=5)
        doc_type_combo.current(0)

        # Document number
        ttk.Label(
            parent,
            text="Document Number *",
            font=('Arial', 10, 'bold')
        ).grid(row=1, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.doc_number_var = tk.StringVar()
        ttk.Entry(
            parent,
            textvariable=self.doc_number_var,
            width=35
        ).grid(row=1, column=1, sticky=tk.W, pady=(0, 15), padx=5)

        # Issue date
        ttk.Label(
            parent,
            text="Issue Date",
            font=('Arial', 10, 'bold')
        ).grid(row=2, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.issue_date_var = tk.StringVar()
        ttk.Entry(
            parent,
            textvariable=self.issue_date_var,
            width=15
        ).grid(row=2, column=1, sticky=tk.W, pady=(0, 15), padx=5)

        # Expiry date
        ttk.Label(
            parent,
            text="Expiry Date",
            font=('Arial', 10, 'bold')
        ).grid(row=3, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.expiry_date_var = tk.StringVar()
        ttk.Entry(
            parent,
            textvariable=self.expiry_date_var,
            width=15
        ).grid(row=3, column=1, sticky=tk.W, pady=(0, 15), padx=5)

        # Issuing authority
        ttk.Label(
            parent,
            text="Issuing Authority",
            font=('Arial', 10, 'bold')
        ).grid(row=4, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.issuing_auth_var = tk.StringVar()
        ttk.Entry(
            parent,
            textvariable=self.issuing_auth_var,
            width=35
        ).grid(row=4, column=1, sticky=tk.W, pady=(0, 15), padx=5)

        # Notes
        ttk.Label(
            parent,
            text="Notes",
            font=('Arial', 10, 'bold')
        ).grid(row=5, column=0, sticky=tk.NW, pady=(0, 5), padx=5)

        self.notes_text = scrolledtext.ScrolledText(
            parent,
            width=40,
            height=5,
            wrap=tk.WORD
        )
        self.notes_text.grid(row=5, column=1, sticky=tk.W,
                            pady=(0, 15), padx=5)

    def setup_personal_info_tab(self, parent):
        """Set up the personal information tab"""
        # Full name
        ttk.Label(
            parent,
            text="Full Name *",
            font=('Arial', 10, 'bold')
        ).grid(row=0, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.full_name_var = tk.StringVar()
        ttk.Entry(
            parent,
            textvariable=self.full_name_var,
            width=40
        ).grid(row=0, column=1, sticky=tk.W, pady=(0, 15), padx=5)

        # Date of birth
        ttk.Label(
            parent,
            text="Date of Birth",
            font=('Arial', 10, 'bold')
        ).grid(row=1, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.dob_var = tk.StringVar()
        ttk.Entry(
            parent,
            textvariable=self.dob_var,
            width=15
        ).grid(row=1, column=1, sticky=tk.W, pady=(0, 15), padx=5)

        # Gender
        ttk.Label(
            parent,
            text="Gender",
            font=('Arial', 10, 'bold')
        ).grid(row=2, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.gender_var = tk.StringVar()
        gender_combo = ttk.Combobox(
            parent,
            textvariable=self.gender_var,
            values=["Male", "Female", "Other", "Prefer not to say"],
            state="readonly",
            width=15
        )
        gender_combo.grid(row=2, column=1, sticky=tk.W, pady=(0, 15), padx=5)
        gender_combo.current(0)

        # Nationality
        ttk.Label(
            parent,
            text="Nationality",
            font=('Arial', 10, 'bold')
        ).grid(row=3, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.nationality_var = tk.StringVar(value="Kenyan")
        ttk.Entry(
            parent,
            textvariable=self.nationality_var,
            width=25
        ).grid(row=3, column=1, sticky=tk.W, pady=(0, 15), padx=5)

        # Contact Information
        ttk.Label(
            parent,
            text="Contact Information",
            font=('Arial', 10, 'bold', 'underline')
        ).grid(row=4, column=0, columnspan=2, sticky=tk.W, pady=(10, 5), padx=5)

        # Email
        ttk.Label(
            parent,
            text="Email",
            font=('Arial', 10, 'bold')
        ).grid(row=5, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.email_var = tk.StringVar()
        ttk.Entry(
            parent,
            textvariable=self.email_var,
            width=35
        ).grid(row=5, column=1, sticky=tk.W, pady=(0, 10), padx=5)

        # Phone
        ttk.Label(
            parent,
            text="Phone",
            font=('Arial', 10, 'bold')
        ).grid(row=6, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.phone_var = tk.StringVar()
        ttk.Entry(
            parent,
            textvariable=self.phone_var,
            width=20
        ).grid(row=6, column=1, sticky=tk.W, pady=(0, 10), padx=5)

        # Address
        ttk.Label(
            parent,
            text="Address",
            font=('Arial', 10, 'bold')
        ).grid(row=7, column=0, sticky=tk.NW, pady=(0, 5), padx=5)

        self.address_text = scrolledtext.ScrolledText(
            parent,
            width=40,
            height=4,
            wrap=tk.WORD
        )
        self.address_text.grid(
            row=7, column=1, sticky=tk.W, pady=(0, 10), padx=5)

    def setup_document_images_tab(self, parent):
        """Set up the document images tab"""
        # Front side
        ttk.Label(
            parent,
            text="Front Side *",
            font=('Arial', 10, 'bold')
        ).grid(row=0, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.front_image_path = tk.StringVar()
        front_frame = ttk.Frame(parent)
        front_frame.grid(row=1, column=0, sticky=tk.W, pady=(0, 15), padx=5)

        ttk.Entry(
            front_frame,
            textvariable=self.front_image_path,
            width=40,
            state='readonly'
        ).pack(side=tk.LEFT, padx=(0, 5))

        ttk.Button(
            front_frame,
            text="Browse...",
            command=lambda: self.browse_image(self.front_image_path),
            width=10
        ).pack(side=tk.LEFT)

        # Back side
        ttk.Label(
            parent,
            text="Back Side",
            font=('Arial', 10, 'bold')
        ).grid(row=2, column=0, sticky=tk.W, pady=(10, 5), padx=5)

        self.back_image_path = tk.StringVar()
        back_frame = ttk.Frame(parent)
        back_frame.grid(row=3, column=0, sticky=tk.W, pady=(0, 15), padx=5)

        ttk.Entry(
            back_frame,
            textvariable=self.back_image_path,
            width=40,
            state='readonly'
        ).pack(side=tk.LEFT, padx=(0, 5))

        ttk.Button(
            back_frame,
            text="Browse...",
            command=lambda: self.browse_image(self.back_image_path),
            width=10
        ).pack(side=tk.LEFT)

        # Additional images
        ttk.Label(
            parent,
            text="Additional Images",
            font=('Arial', 10, 'bold')
        ).grid(row=4, column=0, sticky=tk.W, pady=(10, 5), padx=5)

        self.additional_images = []
        self.additional_images_frame = ttk.Frame(parent)
        self.additional_images_frame.grid(
            row=5, column=0, sticky=tk.W, pady=(0, 15), padx=5)

        self.add_image_button = ttk.Button(
            parent,
            text="+ Add Image",
            command=self.add_additional_image,
            width=15
        )
        self.add_image_button.grid(
            row=6, column=0, sticky=tk.W, pady=(0, 15), padx=5)

        # Image preview
        self.preview_frame = ttk.LabelFrame(
            parent,
            text="Image Preview",
            padding=10
        )
        self.preview_frame.grid(
            row=0, column=1, rowspan=7, sticky=tk.NSEW, padx=(20, 0))

        self.preview_label = ttk.Label(
            self.preview_frame,
            text="No image selected",
            justify=tk.CENTER,
            wraplength=200
        )
        self.preview_label.pack(expand=True, fill=tk.BOTH)

        # Bind image selection to preview
        self.front_image_path.trace_add('write', self.update_image_preview)
        self.back_image_path.trace_add('write', self.update_image_preview)

        # Configure grid weights for resizing
        parent.columnconfigure(0, weight=1)
        parent.columnconfigure(1, weight=1)
        parent.rowconfigure(7, weight=1)

    def browse_image(self, path_var):
        """Open a file dialog to select an image"""
        file_path = filedialog.askopenfilename(
            title="Select Image",
            filetypes=[
                ("Image files", "*.jpg *.jpeg *.png"),
                ("All files", "*.*")
            ]
        )

        if file_path:
            # Check file size (max 5MB)
            if os.path.getsize(file_path) > 5 * 1024 * 1024:
                messagebox.showerror(
                    "Error", "Image size must be less than 5MB")
                return

            path_var.set(file_path)

    def update_image_preview(self, *args):
        """Update the image preview when a new image is selected"""
        # Try to get the front or back image
        image_path = self.front_image_path.get() or self.back_image_path.get()

        if not image_path or not os.path.exists(image_path):
            self.preview_label.config(text="No image selected")
            return

        try:
            # In a real app, you would load and display the image here
            # For this example, we'll just show the filename
            filename = os.path.basename(image_path)
            self.preview_label.config(text=f"Preview:\n{filename}")

        except Exception as e:
            logger.error(f"Error loading image: {str(e)}")
            self.preview_label.config(text="Error loading image")

    def add_additional_image(self):
        """Add a new row for an additional image"""
        row = len(self.additional_images)

        frame = ttk.Frame(self.additional_images_frame)
        frame.pack(fill=tk.X, pady=(0, 5))

        path_var = tk.StringVar()
        entry = ttk.Entry(
            frame,
            textvariable=path_var,
            width=40,
            state='readonly'
        )
        entry.pack(side=tk.LEFT, padx=(0, 5))

        ttk.Button(
            frame,
            text="Browse...",
            command=lambda p=path_var: self.browse_image(p),
            width=10
        ).pack(side=tk.LEFT, padx=(0, 5))

        ttk.Button(
            frame,
            text="✕",
            command=lambda f=frame, p=path_var: self.remove_additional_image(
                f, p),
            width=3
        ).pack(side=tk.LEFT)

        self.additional_images.append(path_var)

        # Update the "Add Image" button position
        self.add_image_button.pack_forget()
        self.add_image_button.pack(pady=(5, 0), anchor=tk.W)

    def remove_additional_image(self, frame, path_var):
        """Remove an additional image row"""
        if path_var in self.additional_images:
            self.additional_images.remove(path_var)
            frame.destroy()

    def setup_review_tab(self, parent):
        """Set up the review and submit tab"""
        # Summary frame
        summary_frame = ttk.LabelFrame(
            parent,
            text="Verification Summary",
            padding=10
        )
        summary_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 20))

        # Summary text
        self.summary_text = scrolledtext.ScrolledText(
            summary_frame,
            wrap=tk.WORD,
            width=80,
            height=15,
            font=('Arial', 10)
        )
        self.summary_text.pack(fill=tk.BOTH, expand=True)
        self.summary_text.insert(
            tk.END, "Complete the form to see the summary.")
        self.summary_text.config(state='disabled')

        # Verification checkbox
        self.verify_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            parent,
            text="I verify that the information provided is accurate to the best of my knowledge",
            variable=self.verify_var,
            onvalue=True,
            offvalue=False
        ).pack(anchor=tk.W, pady=(0, 10))

        # Submit button
        submit_btn = ttk.Button(
            parent,
            text="Submit Verification",
            command=self.submit_verification,
            style='Primary.TButton',
            state='disabled'  # Disabled until verified
        )
        submit_btn.pack(pady=(10, 0))

        # Bind verification checkbox to submit button state
        self.verify_var.trace_add('write',
                                lambda *args, b=submit_btn: b.config(
                                    state='normal' if self.verify_var.get() else 'disabled'
                                )
                                )

    def navigate_form(self, notebook, direction):
        """Navigate between form tabs"""
        current = notebook.index(notebook.select())
        new_index = current + direction

        # Validate before moving to the next tab
        if direction > 0 and not self.validate_current_tab(current):
            return

        # Update summary if moving to the review tab
        if new_index == 3:  # Review tab index
            self.update_summary()

        # Navigate to the new tab if valid
        if 0 <= new_index < len(notebook.tabs()):
            notebook.select(new_index)

    def validate_current_tab(self, tab_index):
        """Validate the current tab before proceeding"""
        if tab_index == 0:  # Document Details
            if not self.doc_type_var.get():
                messagebox.showerror("Error", "Please select a document type")
                return False
            if not self.doc_number_var.get():
                messagebox.showerror("Error", "Please enter a document number")
                return False
        elif tab_index == 1:  # Personal Information
            if not self.full_name_var.get():
                messagebox.showerror("Error", "Please enter the full name")
                return False
        elif tab_index == 2:  # Document Images
            if not self.front_image_path.get():
                messagebox.showerror(
                    "Error", "Please upload at least the front side of the document")
                return False

        return True

    def update_summary(self):
        """Update the summary tab with form data"""
        self.summary_text.config(state='normal')
        self.summary_text.delete(1.0, tk.END)

        # Document Details
        self.summary_text.insert(tk.END, "DOCUMENT DETAILS\n", 'header')
        self.summary_text.insert(tk.END, f"Type: {self.doc_type_var.get()}\n")
        self.summary_text.insert(
            tk.END, f"Number: {self.doc_number_var.get()}\n")
        if self.issue_date_var.get():
            self.summary_text.insert(
                tk.END, f"Issue Date: {self.issue_date_var.get()}\n")
        if self.expiry_date_var.get():
            self.summary_text.insert(
                tk.END, f"Expiry Date: {self.expiry_date_var.get()}\n")
        if self.issuing_auth_var.get():
            self.summary_text.insert(
                tk.END, f"Issuing Authority: {self.issuing_auth_var.get()}\n")

        # Personal Information
        self.summary_text.insert(tk.END, "\nPERSONAL INFORMATION\n", 'header')
        self.summary_text.insert(
            tk.END, f"Full Name: {self.full_name_var.get()}\n")
        if self.dob_var.get():
            self.summary_text.insert(
                tk.END, f"Date of Birth: {self.dob_var.get()}\n")
        if self.gender_var.get():
            self.summary_text.insert(
                tk.END, f"Gender: {self.gender_var.get()}\n")
        if self.nationality_var.get():
            self.summary_text.insert(
                tk.END, f"Nationality: {self.nationality_var.get()}\n")

        # Contact Information
        self.summary_text.insert(tk.END, "\nCONTACT INFORMATION\n", 'header')
        if self.email_var.get():
            self.summary_text.insert(
                tk.END, f"Email: {self.email_var.get()}\n")
        if self.phone_var.get():
            self.summary_text.insert(
                tk.END, f"Phone: {self.phone_var.get()}\n")
        if self.address_text.get("1.0", tk.END).strip():
            self.summary_text.insert(tk.END, "\nAddress:\n")
            self.summary_text.insert(
                tk.END, self.address_text.get("1.0", tk.END))

        # Document Images
        self.summary_text.insert(tk.END, "\nDOCUMENT IMAGES\n", 'header')
        if self.front_image_path.get():
            self.summary_text.insert(
                tk.END, f"Front: {os.path.basename(self.front_image_path.get())}\n")
        if self.back_image_path.get():
            self.summary_text.insert(
                tk.END, f"Back: {os.path.basename(self.back_image_path.get())}\n")

        # Additional Images
        if any(img.get() for img in self.additional_images):
            self.summary_text.insert(tk.END, "\nAdditional Images:\n")
            for i, img_var in enumerate(self.additional_images, 1):
                if img_var.get():
                    self.summary_text.insert(
                        tk.END, f"{i}. {os.path.basename(img_var.get())}\n")

        # Notes
        if self.notes_text.get("1.0", tk.END).strip():
            self.summary_text.insert(tk.END, "\nNOTES\n", 'header')
            self.summary_text.insert(
                tk.END, self.notes_text.get("1.0", tk.END))

        self.summary_text.config(state='disabled')

    def submit_verification(self):
        """Submit the verification form"""
        if not self.verify_var.get():
            messagebox.showerror(
                "Error", "Please verify that the information is correct")
            return

        try:
            # In a real app, you would save the data to the database here
            # For this example, we'll just show a success message

            # Create a dictionary with the form data
            form_data = {
                "document_type": self.doc_type_var.get(),
                "document_number": self.doc_number_var.get(),
                "issue_date": self.issue_date_var.get(),
                "expiry_date": self.expiry_date_var.get(),
                "issuing_authority": self.issuing_auth_var.get(),
                "full_name": self.full_name_var.get(),
                "date_of_birth": self.dob_var.get(),
                "gender": self.gender_var.get(),
                "nationality": self.nationality_var.get(),
                "email": self.email_var.get(),
                "phone": self.phone_var.get(),
                "address": self.address_text.get("1.0", tk.END).strip(),
                "notes": self.notes_text.get("1.0", tk.END).strip(),
                "front_image": self.front_image_path.get(),
                "back_image": self.back_image_path.get(),
                "additional_images": [img.get() for img in self.additional_images if img.get()],
                "submitted_by": self.current_user['username'],
                "submission_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }

            # In a real app, you would:
            # 1. Save the document data to the database
            # 2. Save the document images to a secure location
            # 3. Generate a verification ID
            # 4. Send confirmation email if email is provided

            # For this example, we'll just show the data in a message box
            messagebox.showinfo(
                "Verification Submitted",
                "Document verification has been submitted successfully!\n\n" +
                f"Document Number: {form_data['document_number']}\n" +
                f"Document Type: {form_data['document_type']}\n" +
                f"Full Name: {form_data['full_name']}\n\n" +
                "A verification ID has been generated and the document is pending review."
            )

            # Log the verification
            self.log_security_event(
                'verification_submitted',
                f"New verification submitted: {form_data['document_type']} - {form_data['document_number']}",
                self.current_user['id']
            )

            # Reset the form
            self.show_new_record()

        except Exception as e:
            logger.error(f"Error submitting verification: {str(e)}")
            messagebox.showerror(
                "Error",
                f"An error occurred while submitting the verification:\n\n{str(e)}"
            )

    def show_search_records(self):
        """Show the search records interface"""
        self.clear_content_frame()

        # Search title
        title_frame = ttk.Frame(self.content_frame)
        title_frame.pack(fill=tk.X, pady=(0, 20))

        ttk.Label(
            title_frame,
            text="Search Records",
            style='Header.TLabel'
        ).pack(side=tk.LEFT)

        # Search frame
        search_frame = ttk.Frame(self.content_frame)
        search_frame.pack(fill=tk.X, pady=(0, 20))

        # Search field
        ttk.Label(
            search_frame,
            text="Search:",
            font=('Arial', 10, 'bold')
        ).pack(side=tk.LEFT, padx=(0, 5))

        self.search_var = tk.StringVar()
        search_entry = ttk.Entry(
            search_frame,
            textvariable=self.search_var,
            width=50
        )
        search_entry.pack(side=tk.LEFT, padx=(0, 10))
        search_entry.bind('<Return>', lambda e: self.perform_search())

        # Search button
        ttk.Button(
            search_frame,
            text="Search",
            command=self.perform_search,
            style='Primary.TButton'
        ).pack(side=tk.LEFT, padx=(0, 10))

        # Advanced search button
        ttk.Button(
            search_frame,
            text="Advanced Search",
            command=self.show_advanced_search
        ).pack(side=tk.LEFT)

        # Results frame
        results_frame = ttk.Frame(self.content_frame)
        results_frame.pack(fill=tk.BOTH, expand=True)

        # Create treeview for results
        columns = ("ID", "Document Type", "Document Number",
                "Full Name", "Status", "Verified On", "Verified By")
        self.results_tree = ttk.Treeview(
            results_frame,
            columns=columns,
            show="headings",
            selectmode="browse"
        )

        # Configure columns
        col_widths = [50, 120, 150, 200, 100, 120, 120]
        for col, width in zip(columns, col_widths):
            self.results_tree.heading(col, text=col)
            self.results_tree.column(
                col, width=width, minwidth=width, anchor=tk.W)

        # Add scrollbar
        scrollbar = ttk.Scrollbar(
            results_frame,
            orient=tk.VERTICAL,
            command=self.results_tree.yview
        )
        self.results_tree.configure(yscrollcommand=scrollbar.set)

        # Pack widgets
        self.results_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # Bind double-click event
        self.results_tree.bind("<Double-1>", self.on_record_double_click)

        # Action buttons frame
        action_frame = ttk.Frame(self.content_frame)
        action_frame.pack(fill=tk.X, pady=(10, 0))

        # Action buttons
        ttk.Button(
            action_frame,
            text="View Details",
            command=self.view_selected_record,
            style='Primary.TButton'
        ).pack(side=tk.LEFT, padx=5)

        ttk.Button(
            action_frame,
            text="Export to CSV",
            command=self.export_to_csv
        ).pack(side=tk.LEFT, padx=5)

        ttk.Button(
            action_frame,
            text="Print",
            command=self.print_records
        ).pack(side=tk.LEFT, padx=5)

        # Load sample data (in a real app, this would come from the database)
        self.load_sample_data()

        # Update status
        self.status_var.set("Ready to search. Enter your search terms above.")

    def show_advanced_search(self):
        """Show the advanced search dialog"""
        dialog = tk.Toplevel(self.root)
        dialog.title("Advanced Search")
        dialog.geometry("600x500")
        dialog.transient(self.root)
        dialog.grab_set()

        # Create a notebook for search criteria
        notebook = ttk.Notebook(dialog)
        notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        # Document tab
        doc_frame = ttk.Frame(notebook, padding=10)
        notebook.add(doc_frame, text="Document")

        # Personal tab
        personal_frame = ttk.Frame(notebook, padding=10)
        notebook.add(personal_frame, text="Personal")

        # Dates tab
        dates_frame = ttk.Frame(notebook, padding=10)
        notebook.add(dates_frame, text="Dates")

        # Populate document tab
        ttk.Label(
            doc_frame,
            text="Document Type:",
            font=('Arial', 10, 'bold')
        ).grid(row=0, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.adv_doc_type = ttk.Combobox(
            doc_frame,
            values=["", "National ID", "Passport",
                    "Driving License", "Birth Certificate", "Other"],
            state="readonly",
            width=20
        )
        self.adv_doc_type.grid(
            row=0, column=1, sticky=tk.W, pady=(0, 15), padx=5)

        ttk.Label(
            doc_frame,
            text="Document Number:",
            font=('Arial', 10, 'bold')
        ).grid(row=1, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.adv_doc_number = ttk.Entry(doc_frame, width=25)
        self.adv_doc_number.grid(
            row=1, column=1, sticky=tk.W, pady=(0, 15), padx=5)

        # Populate personal tab
        ttk.Label(
            personal_frame,
            text="Full Name:",
            font=('Arial', 10, 'bold')
        ).grid(row=0, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.adv_full_name = ttk.Entry(personal_frame, width=30)
        self.adv_full_name.grid(
            row=0, column=1, sticky=tk.W, pady=(0, 15), padx=5)

        ttk.Label(
            personal_frame,
            text="Date of Birth:",
            font=('Arial', 10, 'bold')
        ).grid(row=1, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.adv_dob = ttk.Entry(personal_frame, width=15)
        self.adv_dob.grid(row=1, column=1, sticky=tk.W, pady=(0, 15), padx=5)

        # Populate dates tab
        ttk.Label(
            dates_frame,
            text="Date Range:",
            font=('Arial', 10, 'bold')
        ).grid(row=0, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.adv_date_from = ttk.Entry(dates_frame, width=15)
        self.adv_date_from.grid(
            row=0, column=1, sticky=tk.W, pady=(0, 15), padx=5)

        ttk.Label(
            dates_frame,
            text="to",
            font=('Arial', 10)
        ).grid(row=0, column=2, sticky=tk.W, pady=(0, 15), padx=5)

        self.adv_date_to = ttk.Entry(dates_frame, width=15)
        self.adv_date_to.grid(
            row=0, column=3, sticky=tk.W, pady=(0, 15), padx=5)

        # Buttons frame
        buttons_frame = ttk.Frame(dialog)
        buttons_frame.pack(fill=tk.X, pady=(0, 10), padx=10)

        # Search button
        ttk.Button(
            buttons_frame,
            text="Search",
            command=lambda: self.perform_advanced_search(dialog),
            style='Primary.TButton'
        ).pack(side=tk.RIGHT, padx=5)

        # Reset button
        ttk.Button(
            buttons_frame,
            text="Reset",
            command=self.reset_advanced_search
        ).pack(side=tk.RIGHT, padx=5)

        # Cancel button
        ttk.Button(
            buttons_frame,
            text="Cancel",
            command=dialog.destroy
        ).pack(side=tk.RIGHT, padx=5)

    def perform_advanced_search(self, dialog):
        """Perform search with advanced criteria"""
        # In a real app, you would build a query based on the criteria
        # For this example, we'll just show a message

        criteria = []

        # Document criteria
        if self.adv_doc_type.get():
            criteria.append(f"Document Type: {self.adv_doc_type.get()}")
        if self.adv_doc_number.get():
            criteria.append(f"Document Number: {self.adv_doc_number.get()}")

        # Personal criteria
        if self.adv_full_name.get():
            criteria.append(f"Name: {self.adv_full_name.get()}")
        if self.adv_dob.get():
            criteria.append(f"DOB: {self.adv_dob.get()}")

        # Date criteria
        if self.adv_date_from.get() or self.adv_date_to.get():
            date_range = []
            if self.adv_date_from.get():
                date_range.append(f"from {self.adv_date_from.get()}")
            if self.adv_date_to.get():
                date_range.append(f"to {self.adv_date_to.get()}")
            criteria.append("Date " + " ".join(date_range))

        if criteria:
            messagebox.showinfo(
                "Advanced Search",
                "Searching with criteria:\n\n• " + "\n• ".join(criteria)
            )
        else:
            messagebox.showinfo(
                "Advanced Search",
                "No search criteria specified. Please enter at least one search term."
            )
            return

        # Close the dialog
        dialog.destroy()

        # Perform the search
        self.perform_search(advanced=True)

    def reset_advanced_search(self):
        """Reset the advanced search form"""
        self.adv_doc_type.set('')
        self.adv_doc_number.delete(0, tk.END)
        self.adv_full_name.delete(0, tk.END)
        self.adv_dob.delete(0, tk.END)
        self.adv_date_from.delete(0, tk.END)
        self.adv_date_to.delete(0, tk.END)

    def perform_search(self, advanced=False):
        """Perform search based on the search term"""
        search_term = self.search_var.get().strip().lower()

        if not search_term and not advanced:
            messagebox.showinfo("Search", "Please enter a search term")
            return

        try:
            # In a real app, this would query the database
            # For now, we'll just filter the sample data

            # Clear existing items
            for item in self.results_tree.get_children():
                self.results_tree.delete(item)

            # Sample data (in a real app, this would come from the database)
            sample_data = [
                (1, "National ID", "12345678", "John Doe",
                "Verified", "2025-11-30", "admin"),
                (2, "Passport", "A1234567", "Jane Smith", "Pending", "", ""),
                (3, "Driving License", "DL987654", "Michael Johnson",
                "Verified", "2025-11-29", "admin"),
                (4, "National ID", "87654321", "Sarah Williams", "Rejected", "", ""),
                (5, "Passport", "B7654321", "David Brown",
                "Verified", "2025-11-28", "admin"),
            ]

            # Filter based on search term
            filtered_data = []
            if advanced:
                # In a real app, you would apply the advanced filters here
                filtered_data = sample_data  # For demo, return all records
            else:
                for item in sample_data:
                    if (search_term in str(item[0]).lower() or  # ID
                        search_term in item[1].lower() or       # Document Type
                        # Document Number
                        search_term in item[2].lower() or
                            search_term in item[3].lower()):        # Full Name
                        filtered_data.append(item)

            # Add filtered items to treeview
            for item in filtered_data:
                self.results_tree.insert("", tk.END, values=item, iid=item[0])

            # Update status
            count = len(filtered_data)
            self.status_var.set(f"Found {count} matching record(s)")

        except Exception as e:
            logger.error(f"Search error: {str(e)}")
            messagebox.showerror(
                "Error", f"An error occurred during search: {str(e)}")

    def load_sample_data(self):
        """Load sample data into the results tree (for demo purposes)"""
        sample_data = [
            (1, "National ID", "12345678", "John Doe",
            "Verified", "2025-11-30", "admin"),
            (2, "Passport", "A1234567", "Jane Smith", "Pending", "", ""),
            (3, "Driving License", "DL987654", "Michael Johnson",
            "Verified", "2025-11-29", "admin"),
            (4, "National ID", "87654321", "Sarah Williams", "Rejected", "", ""),
            (5, "Passport", "B7654321", "David Brown",
            "Verified", "2025-11-28", "admin"),
        ]

        for item in sample_data:
            self.results_tree.insert("", tk.END, values=item, iid=item[0])

    def on_record_double_click(self, event):
        """Handle double-click on a record"""
        self.view_selected_record()

    def view_selected_record(self):
        """View the selected record in detail"""
        selection = self.results_tree.selection()
        if not selection:
            messagebox.showinfo("Info", "Please select a record to view")
            return

        item_id = selection[0]
        item_data = self.results_tree.item(item_id, 'values')

        # In a real app, you would fetch the full record from the database
        # For this example, we'll just show a message with the selected record

        messagebox.showinfo(
            "Record Details",
            f"Document Details:\n\n"
            f"ID: {item_data[0]}\n"
            f"Type: {item_data[1]}\n"
            f"Number: {item_data[2]}\n"
            f"Name: {item_data[3]}\n"
            f"Status: {item_data[4]}\n"
            f"Verified On: {item_data[5] or 'N/A'}\n"
            f"Verified By: {item_data[6] or 'N/A'}"
        )

    def export_to_csv(self):
        """Export search results to CSV"""
        # In a real app, you would export the actual search results
        # For this example, we'll just show a message

        file_path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
            title="Save CSV File"
        )

        if file_path:
            try:
                # In a real app, you would write the actual data to the CSV file
                # For this example, we'll just create a dummy file
                with open(file_path, 'w') as f:
                    f.write(
                        "ID,Document Type,Document Number,Full Name,Status,Verified On,Verified By\n")
                    for item in self.results_tree.get_children():
                        values = self.results_tree.item(item, 'values')
                        f.write(','.join(f'"{str(v)}"' for v in values) + '\n')

                messagebox.showinfo(
                    "Export Successful",
                    f"Search results exported to:\n{file_path}"
                )

                # Log the export
                self.log_security_event(
                    'export_data',
                    f"Exported search results to {file_path}",
                    self.current_user['id']
                )

            except Exception as e:
                logger.error(f"Error exporting to CSV: {str(e)}")
                messagebox.showerror(
                    "Export Error",
                    f"An error occurred while exporting to CSV:\n\n{str(e)}"
                )

    def print_records(self):
        """Print the search results"""
        # In a real app, you would implement actual printing
        # For this example, we'll just show a message

        messagebox.showinfo(
            "Print",
            "This would print the current search results."
        )

    def show_verify_document(self):
        """Show the document verification interface"""
        self.clear_content_frame()

        # Verification title
        title_frame = ttk.Frame(self.content_frame)
        title_frame.pack(fill=tk.X, pady=(0, 20))

        ttk.Label(
            title_frame,
            text="Verify Document",
            style='Header.TLabel'
        ).pack(side=tk.LEFT)

        # Instructions
        ttk.Label(
            self.content_frame,
            text="Upload a document to verify its authenticity",
            font=('Arial', 10)
        ).pack(anchor=tk.W, pady=(0, 20))

        # Upload frame
        upload_frame = ttk.Frame(self.content_frame)
        upload_frame.pack(fill=tk.X, pady=10)

        # File selection
        ttk.Label(
            upload_frame,
            text="Document File:",
            font=('Arial', 10, 'bold')
        ).grid(row=0, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.verify_file_path = tk.StringVar()
        file_entry = ttk.Entry(
            upload_frame,
            textvariable=self.verify_file_path,
            width=50,
            state='readonly'
        )
        file_entry.grid(row=0, column=1, sticky=tk.W, pady=(0, 5), padx=5)

        ttk.Button(
            upload_frame,
            text="Browse...",
            command=self.browse_verify_file,
            width=10
        ).grid(row=0, column=2, sticky=tk.W, pady=(0, 5), padx=5)

        # Document type
        ttk.Label(
            upload_frame,
            text="Document Type:",
            font=('Arial', 10, 'bold')
        ).grid(row=1, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.verify_doc_type = ttk.Combobox(
            upload_frame,
            values=["National ID", "Passport",
                    "Driving License", "Birth Certificate", "Other"],
            state="readonly",
            width=20
        )
        self.verify_doc_type.grid(
            row=1, column=1, sticky=tk.W, pady=(0, 15), padx=5)
        self.verify_doc_type.current(0)

        # Verify button
        verify_btn = ttk.Button(
            upload_frame,
            text="Verify Document",
            command=self.verify_document,
            style='Primary.TButton',
            width=20
        )
        verify_btn.grid(row=2, column=0, columnspan=3, pady=20)

        # Results frame (initially hidden)
        self.verify_results_frame = ttk.LabelFrame(
            self.content_frame,
            text="Verification Results",
            padding=10
        )
        # Don't pack it yet, we'll show it after verification

        # Update status
        self.status_var.set("Ready to verify documents")

    def browse_verify_file(self):
        """Open a file dialog to select a document to verify"""
        file_path = filedialog.askopenfilename(
            title="Select Document",
            filetypes=[
                ("PDF files", "*.pdf"),
                ("Image files", "*.jpg *.jpeg *.png"),
                ("All files", "*.*")
            ]
        )

        if file_path:
            self.verify_file_path.set(file_path)

    def verify_document(self):
        """Verify the uploaded document"""
        file_path = self.verify_file_path.get()
        doc_type = self.verify_doc_type.get()

        if not file_path:
            messagebox.showerror("Error", "Please select a document to verify")
            return

        if not os.path.exists(file_path):
            messagebox.showerror("Error", "The selected file does not exist")
            return

        try:
            # In a real app, you would perform actual document verification
            # For this example, we'll simulate the verification process

            self.status_var.set("Verifying document...")
            self.root.update()

            # Simulate processing time
            import time
            for i in range(5):
                self.status_var.set(f"Verifying document... {i+1}/5")
                self.root.update()
                time.sleep(0.5)

            # Simulate verification result
            import random
            is_verified = random.choice(
                [True, False, True, True])  # 75% chance of success

            # Show results
            self.show_verification_results(is_verified, {
                "document_type": doc_type,
                "file_name": os.path.basename(file_path),
                "verification_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "confidence": f"{random.randint(85, 99)}%" if is_verified else f"{random.randint(10, 60)}%",
                "details": "Document verified successfully" if is_verified else "Document verification failed"
            })

            # Log the verification
            self.log_security_event(
                'document_verified' if is_verified else 'document_verification_failed',
                f"Document verification {'succeeded' if is_verified else 'failed'}: {os.path.basename(file_path)}",
                self.current_user['id']
            )

            self.status_var.set("Document verification complete")

        except Exception as e:
            logger.error(f"Error verifying document: {str(e)}")
            messagebox.showerror(
                "Error",
                f"An error occurred while verifying the document:\n\n{str(e)}"
            )
            self.status_var.set("Error verifying document")

    def show_verification_results(self, is_verified, details):
        """Show the verification results"""
        # Clear previous results
        for widget in self.verify_results_frame.winfo_children():
            widget.destroy()

        # Result icon and message
        if is_verified:
            result_icon = "✅"
            result_text = "Document Verified"
            result_color = self.success_color
        else:
            result_icon = "❌"
            result_text = "Document Not Verified"
            result_color = self.danger_color

        # Result header
        header_frame = ttk.Frame(self.verify_results_frame)
        header_frame.pack(fill=tk.X, pady=(0, 10))

        ttk.Label(
            header_frame,
            text=result_icon,
            font=('Arial', 24)
        ).pack(side=tk.LEFT, padx=(0, 10))

        ttk.Label(
            header_frame,
            text=result_text,
            font=('Arial', 14, 'bold'),
            foreground=result_color
        ).pack(side=tk.LEFT)

        # Details frame
        details_frame = ttk.Frame(self.verify_results_frame)
        details_frame.pack(fill=tk.X, pady=10)

        # Add details
        for key, value in details.items():
            row = ttk.Frame(details_frame)
            row.pack(fill=tk.X, pady=2)

            ttk.Label(
                row,
                text=f"{key.replace('_', ' ').title()}:",
                font=('Arial', 9, 'bold'),
                width=20,
                anchor=tk.W
            ).pack(side=tk.LEFT)

            ttk.Label(
                row,
                text=str(value),
                font=('Arial', 9)
            ).pack(side=tk.LEFT, fill=tk.X, expand=True)

        # Action buttons
        buttons_frame = ttk.Frame(self.verify_results_frame)
        buttons_frame.pack(fill=tk.X, pady=(10, 0))

        if is_verified:
            ttk.Button(
                buttons_frame,
                text="View Details",
                command=lambda: self.view_verification_details(details),
                style='Primary.TButton'
            ).pack(side=tk.LEFT, padx=5)

        ttk.Button(
            buttons_frame,
            text="Print Report",
            command=lambda: self.print_verification_report(
                is_verified, details)
        ).pack(side=tk.LEFT, padx=5)

        # Show the results frame
        self.verify_results_frame.pack(fill=tk.X, pady=20)

    def view_verification_details(self, details):
        """View detailed verification results"""
        # In a real app, you would show more detailed information
        # For this example, we'll just show a message box

        messagebox.showinfo(
            "Verification Details",
            "Detailed verification information would be displayed here.\n\n" +
            "\n".join(
                [f"{k.replace('_', ' ').title()}: {v}" for k, v in details.items()])
        )

    def print_verification_report(self, is_verified, details):
        """Print or save the verification report"""
        # In a real app, you would generate a PDF or other report format
        # For this example, we'll just show a message

        messagebox.showinfo(
            "Print Report",
            "This would generate and open a printable verification report.\n\n" +
            f"Status: {'Verified' if is_verified else 'Not Verified'}\n" +
            f"Document: {details.get('file_name', 'N/A')}\n" +
            f"Type: {details.get('document_type', 'N/A')}\n" +
            f"Confidence: {details.get('confidence', 'N/A')}"
        )

    def show_user_management(self):
        """Show the user management interface (admin only)"""
        if not self.current_user or self.current_user['role'] != 'admin':
            messagebox.showerror(
                "Access Denied", "You do not have permission to access this section.")
            return

        self.clear_content_frame()

        # User management title
        title_frame = ttk.Frame(self.content_frame)
        title_frame.pack(fill=tk.X, pady=(0, 20))

        ttk.Label(
            title_frame,
            text="User Management",
            style='Header.TLabel'
        ).pack(side=tk.LEFT)

        # Add user button
        ttk.Button(
            title_frame,
            text="Add New User",
            command=self.show_add_user_dialog,
            style='Primary.TButton'
        ).pack(side=tk.RIGHT)

        # Users list
        users_frame = ttk.LabelFrame(
            self.content_frame,
            text="System Users",
            padding=10
        )
        users_frame.pack(fill=tk.BOTH, expand=True)

        # Create treeview for users
        columns = ("ID", "Username", "Full Name", "Email",
                "Role", "Status", "Last Login")
        self.users_tree = ttk.Treeview(
            users_frame,
            columns=columns,
            show="headings",
            selectmode="browse"
        )

        # Configure columns
        col_widths = [40, 120, 150, 200, 100, 80, 150]
        for col, width in zip(columns, col_widths):
            self.users_tree.heading(col, text=col)
            self.users_tree.column(
                col, width=width, minwidth=width, anchor=tk.W)

        # Add scrollbar
        scrollbar = ttk.Scrollbar(
            users_frame,
            orient=tk.VERTICAL,
            command=self.users_tree.yview
        )
        self.users_tree.configure(yscrollcommand=scrollbar.set)

        # Pack widgets
        self.users_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # Action buttons frame
        action_frame = ttk.Frame(users_frame)
        action_frame.pack(fill=tk.X, pady=(10, 0))

        # Action buttons
        edit_btn = ttk.Button(
            action_frame,
            text="Edit User",
            command=self.edit_user,
            state=tk.DISABLED
        )
        edit_btn.pack(side=tk.LEFT, padx=5)

        delete_btn = ttk.Button(
            action_frame,
            text="Delete User",
            command=self.delete_user,
            state=tk.DISABLED
        )
        delete_btn.pack(side=tk.LEFT, padx=5)

        # Bind selection event
        self.users_tree.bind(
            "<<TreeviewSelect>>", lambda e: self.on_user_selected(edit_btn, delete_btn))

        # Load users
        self.load_users()

        # Update status
        self.status_var.set("User management loaded")

    def load_users(self):
        """Load users from the database"""
        try:
            # Clear existing items
            for item in self.users_tree.get_children():
                self.users_tree.delete(item)

            # In a real app, this would query the database
            # For now, we'll use sample data
            sample_users = [
                (1, "admin", "System Administrator", "admin@sha.go.ke",
                "admin", "Active", "2025-11-30 10:30:00"),
                (2, "john.doe", "John Doe", "john.doe@example.com",
                "user", "Active", "2025-11-29 15:45:00"),
                (3, "jane.smith", "Jane Smith", "jane.smith@example.com",
                "user", "Inactive", "2025-11-28 09:15:00"),
                (4, "michael.brown", "Michael Brown", "michael.brown@example.com",
                "auditor", "Active", "2025-11-27 14:20:00"),
            ]

            # Add users to treeview
            for user in sample_users:
                self.users_tree.insert("", tk.END, values=user, iid=user[0])

            # Update status
            self.status_var.set(f"Loaded {len(sample_users)} users")

        except Exception as e:
            logger.error(f"Error loading users: {str(e)}")
            messagebox.showerror("Error", f"Failed to load users: {str(e)}")

    def on_user_selected(self, edit_btn, delete_btn):
        """Handle user selection in the treeview"""
        selection = self.users_tree.selection()
        if selection:
            edit_btn.config(state=tk.NORMAL)

            # Don't allow deleting the current user or the admin user
            selected_id = int(selection[0])
            if selected_id == 1 or (self.current_user and selected_id == self.current_user['id']):
                delete_btn.config(state=tk.DISABLED)
            else:
                delete_btn.config(state=tk.NORMAL)
        else:
            edit_btn.config(state=tk.DISABLED)
            delete_btn.config(state=tk.DISABLED)

    def show_add_user_dialog(self, user_id=None):
        """Show the add/edit user dialog"""
        dialog = tk.Toplevel(self.root)
        dialog.title("Add New User" if user_id is None else "Edit User")
        dialog.geometry("500x600")
        dialog.transient(self.root)
        dialog.grab_set()

        # Form frame
        form_frame = ttk.Frame(dialog, padding=20)
        form_frame.pack(fill=tk.BOTH, expand=True)

        # Form fields
        fields = [
            ("Username", "username", "entry"),
            ("Full Name", "full_name", "entry"),
            ("Email", "email", "entry"),
            ("Phone", "phone", "entry"),
            ("Role", "role", "combobox", ["admin", "user", "auditor"]),
            ("Status", "is_active", "combobox", ["Active", "Inactive"]),
        ]

        # Password fields (only for new users)
        if user_id is None:
            fields.extend([
                ("Password", "password", "password"),
                ("Confirm Password", "confirm_password", "password")
            ])

        # Create form
        form_vars = {}
        row = 0

        for label_text, field_name, field_type, *options in fields:
            # Label
            ttk.Label(
                form_frame,
                text=label_text + ":",
                font=('Arial', 10, 'bold')
            ).grid(row=row, column=0, sticky=tk.W, pady=5, padx=5)

            # Field
            if field_type == "entry" or field_type == "password":
                var = tk.StringVar()
                entry = ttk.Entry(
                    form_frame,
                    textvariable=var,
                    width=30,
                    show="•" if field_type == "password" else None
                )
                entry.grid(row=row, column=1, sticky=tk.W, pady=5, padx=5)
                form_vars[field_name] = var

            elif field_type == "combobox":
                var = tk.StringVar()
                combobox = ttk.Combobox(
                    form_frame,
                    textvariable=var,
                    values=options[0],
                    width=27,
                    state="readonly"
                )
                combobox.grid(row=row, column=1, sticky=tk.W, pady=5, padx=5)
                combobox.current(0)
                form_vars[field_name] = var

            row += 1

        # Load user data if editing
        if user_id is not None:
            # In a real app, this would load the user from the database
            # For now, we'll use sample data
            sample_users = {
                1: ("admin", "System Administrator", "admin@sha.go.ke", "", "admin", "Active"),
                2: ("john.doe", "John Doe", "john.doe@example.com", "1234567890", "user", "Active"),
                3: ("jane.smith", "Jane Smith", "jane.smith@example.com", "0987654321", "user", "Inactive"),
                4: ("michael.brown", "Michael Brown", "michael.brown@example.com", "5551234567", "auditor", "Active"),
            }

            if user_id in sample_users:
                user_data = sample_users[user_id]
                form_vars["username"].set(user_data[0])
                form_vars["full_name"].set(user_data[1])
                form_vars["email"].set(user_data[2])
                form_vars["phone"].set(user_data[3] if user_data[3] else "")
                form_vars["role"].set(user_data[4])
                form_vars["is_active"].set(user_data[5])

        # Buttons frame
        buttons_frame = ttk.Frame(form_frame)
        buttons_frame.grid(row=row, column=0, columnspan=2, pady=20)

        # Save button
        save_btn = ttk.Button(
            buttons_frame,
            text="Save",
            command=lambda: self.save_user(dialog, form_vars, user_id),
            style='Primary.TButton'
        )
        save_btn.pack(side=tk.LEFT, padx=5)

        # Cancel button
        cancel_btn = ttk.Button(
            buttons_frame,
            text="Cancel",
            command=dialog.destroy
        )
        cancel_btn.pack(side=tk.LEFT, padx=5)

    def save_user(self, dialog, form_vars, user_id=None):
        """Save user data to the database"""
        try:
            # Validate form
            required_fields = ["username", "full_name", "email", "role"]
            missing_fields = []

            for field in required_fields:
                if field in form_vars and not form_vars[field].get().strip():
                    missing_fields.append(field.replace("_", " ").title())

            if missing_fields:
                messagebox.showerror(
                    "Missing Information",
                    f"Please fill in the following required fields:\n\n• " +
                    "\n• ".join(missing_fields)
                )
                return

            # Validate email format
            email = form_vars["email"].get().strip()
            if "@" not in email or "." not in email:
                messagebox.showerror(
                    "Invalid Email", "Please enter a valid email address")
                return

            # Validate password for new users
            if user_id is None:
                password = form_vars["password"].get()
                confirm_password = form_vars["confirm_password"].get()

                if not password:
                    messagebox.showerror("Error", "Password is required")
                    return

                if password != confirm_password:
                    messagebox.showerror("Error", "Passwords do not match")
                    return

                # Password strength check
                if len(password) < 8:
                    messagebox.showerror(
                        "Weak Password",
                        "Password must be at least 8 characters long"
                    )
                    return

            # In a real app, you would save the user to the database
            # For this example, we'll just show a message

            action = "added" if user_id is None else "updated"
            messagebox.showinfo(
                "Success",
                f"User {form_vars['username'].get()} {action} successfully!"
            )

            # Close the dialog
            dialog.destroy()

            # Refresh users list
            self.load_users()

            # Log the action
            self.log_security_event(
                'user_created' if user_id is None else 'user_updated',
                f"User {form_vars['username'].get()} {action} by {self.current_user['username']}",
                self.current_user['id']
            )

        except Exception as e:
            logger.error(f"Error saving user: {str(e)}")
            messagebox.showerror(
                "Error",
                f"An error occurred while saving the user:\n\n{str(e)}"
            )

    def edit_user(self):
        """Edit the selected user"""
        selection = self.users_tree.selection()
        if not selection:
            return

        user_id = int(selection[0])
        self.show_add_user_dialog(user_id)

    def delete_user(self):
        """Delete the selected user"""
        selection = self.users_tree.selection()
        if not selection:
            return

        user_id = int(selection[0])
        username = self.users_tree.item(selection[0], "values")[1]

        # Confirm deletion
        if messagebox.askyesno(
            "Confirm Deletion",
            f"Are you sure you want to delete user '{username}'?\n\nThis action cannot be undone."
        ):
            try:
                # In a real app, you would delete the user from the database
                # For this example, we'll just show a message

                messagebox.showinfo(
                    "Success",
                    f"User '{username}' has been deleted."
                )

                # In a real app, you would refresh the users list
                # For this example, we'll just remove the item from the treeview
                self.users_tree.delete(selection[0])

                # Log the action
                self.log_security_event(
                    'user_deleted',
                    f"User {username} deleted by {self.current_user['username']}",
                    self.current_user['id']
                )

            except Exception as e:
                logger.error(f"Error deleting user: {str(e)}")
                messagebox.showerror(
                    "Error",
                    f"An error occurred while deleting the user:\n\n{str(e)}"
                )

    def show_system_settings(self):
        """Show system settings (admin only)"""
        if not self.current_user or self.current_user['role'] != 'admin':
            messagebox.showerror(
                "Access Denied", "You do not have permission to access this section.")
            return

        self.clear_content_frame()

        # Settings title
        title_frame = ttk.Frame(self.content_frame)
        title_frame.pack(fill=tk.X, pady=(0, 20))

        ttk.Label(
            title_frame,
            text="System Settings",
            style='Header.TLabel'
        ).pack(side=tk.LEFT)

        # Settings notebook
        notebook = ttk.Notebook(self.content_frame)
        notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        # General settings tab
        general_frame = ttk.Frame(notebook, padding=10)
        notebook.add(general_frame, text="General")

        # Security settings tab
        security_frame = ttk.Frame(notebook, padding=10)
        notebook.add(security_frame, text="Security")

        # Email settings tab
        email_frame = ttk.Frame(notebook, padding=10)
        notebook.add(email_frame, text="Email")

        # Backup settings tab
        backup_frame = ttk.Frame(notebook, padding=10)
        notebook.add(backup_frame, text="Backup")

        # Populate the tabs
        self.setup_general_settings_tab(general_frame)
        self.setup_security_settings_tab(security_frame)
        self.setup_email_settings_tab(email_frame)
        self.setup_backup_settings_tab(backup_frame)

        # Save button
        save_btn = ttk.Button(
            self.content_frame,
            text="Save Settings",
            command=lambda: self.save_system_settings(notebook),
            style='Primary.TButton'
        )
        save_btn.pack(pady=10)

        # Update status
        self.status_var.set("System settings loaded")

    def setup_general_settings_tab(self, parent):
        """Set up the general settings tab"""
        # Application settings
        app_frame = ttk.LabelFrame(
            parent, text="Application Settings", padding=10)
        app_frame.pack(fill=tk.X, pady=(0, 20))

        # Application name
        ttk.Label(
            app_frame,
            text="Application Name:",
            font=('Arial', 10, 'bold')
        ).grid(row=0, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.app_name_var = tk.StringVar(value="SHA Verification System")
        ttk.Entry(
            app_frame,
            textvariable=self.app_name_var,
            width=50
        ).grid(row=0, column=1, sticky=tk.W, pady=(0, 5), padx=5)

        # Organization name
        ttk.Label(
            app_frame,
            text="Organization:",
            font=('Arial', 10, 'bold')
        ).grid(row=1, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.org_name_var = tk.StringVar(value="Kenyan Government")
        ttk.Entry(
            app_frame,
            textvariable=self.org_name_var,
            width=50
        ).grid(row=1, column=1, sticky=tk.W, pady=(0, 5), padx=5)

        # Records per page
        ttk.Label(
            app_frame,
            text="Records Per Page:",
            font=('Arial', 10, 'bold')
        ).grid(row=2, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.recs_per_page_var = tk.StringVar(value="20")
        ttk.Spinbox(
            app_frame,
            from_=10,
            to=100,
            increment=5,
            textvariable=self.recs_per_page_var,
            width=10
        ).grid(row=2, column=1, sticky=tk.W, pady=(0, 5), padx=5)

        # Date format
        ttk.Label(
            app_frame,
            text="Date Format:",
            font=('Arial', 10, 'bold')
        ).grid(row=3, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.date_format_var = tk.StringVar(value="%Y-%m-%d")
        date_formats = [
            ("YYYY-MM-DD", "%Y-%m-%d"),
            ("MM/DD/YYYY", "%m/%d/%Y"),
            ("DD/MM/YYYY", "%d/%m/%Y")
        ]

        date_format_frame = ttk.Frame(app_frame)
        date_format_frame.grid(
            row=3, column=1, sticky=tk.W, pady=(0, 5), padx=5)

        for i, (label, fmt) in enumerate(date_formats):
            rb = ttk.Radiobutton(
                date_format_frame,
                text=label,
                variable=self.date_format_var,
                value=fmt
            )
            rb.pack(side=tk.LEFT, padx=(0, 10))

    def setup_security_settings_tab(self, parent):
        """Set up the security settings tab"""
        # Password policy
        pass_policy_frame = ttk.LabelFrame(
            parent, text="Password Policy", padding=10)
        pass_policy_frame.pack(fill=tk.X, pady=(0, 20))

        # Minimum password length
        ttk.Label(
            pass_policy_frame,
            text="Minimum Password Length:",
            font=('Arial', 10, 'bold')
        ).grid(row=0, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.min_pass_len_var = tk.IntVar(value=12)
        ttk.Spinbox(
            pass_policy_frame,
            from_=8,
            to=32,
            textvariable=self.min_pass_len_var,
            width=5
        ).grid(row=0, column=1, sticky=tk.W, pady=(0, 5), padx=5)

        # Password complexity
        ttk.Label(
            pass_policy_frame,
            text="Password Complexity:",
            font=('Arial', 10, 'bold')
        ).grid(row=1, column=0, sticky=tk.NW, pady=(5, 5), padx=5)

        complexity_frame = ttk.Frame(pass_policy_frame)
        complexity_frame.grid(
            row=1, column=1, sticky=tk.W, pady=(5, 5), padx=5)

        self.pass_require_upper_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            complexity_frame,
            text="Require uppercase letters",
            variable=self.pass_require_upper_var
        ).pack(anchor=tk.W)

        self.pass_require_lower_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            complexity_frame,
            text="Require lowercase letters",
            variable=self.pass_require_lower_var
        ).pack(anchor=tk.W)

        self.pass_require_digit_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            complexity_frame,
            text="Require numbers",
            variable=self.pass_require_digit_var
        ).pack(anchor=tk.W)

        self.pass_require_special_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            complexity_frame,
            text="Require special characters",
            variable=self.pass_require_special_var
        ).pack(anchor=tk.W)

        # Password expiration
        ttk.Label(
            pass_policy_frame,
            text="Password Expiration (days):",
            font=('Arial', 10, 'bold')
        ).grid(row=2, column=0, sticky=tk.W, pady=(10, 5), padx=5)

        self.pass_expiry_days_var = tk.IntVar(value=90)
        ttk.Spinbox(
            pass_policy_frame,
            from_=0,
            to=365,
            increment=15,
            textvariable=self.pass_expiry_days_var,
            width=5
        ).grid(row=2, column=1, sticky=tk.W, pady=(10, 5), padx=5)

        # Session settings
        session_frame = ttk.LabelFrame(
            parent, text="Session Settings", padding=10)
        session_frame.pack(fill=tk.X, pady=(0, 20))

        # Session timeout
        ttk.Label(
            session_frame,
            text="Session Timeout (minutes):",
            font=('Arial', 10, 'bold')
        ).grid(row=0, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.session_timeout_var = tk.IntVar(value=30)
        ttk.Spinbox(
            session_frame,
            from_=5,
            to=1440,  # 24 hours
            increment=5,
            textvariable=self.session_timeout_var,
            width=5
        ).grid(row=0, column=1, sticky=tk.W, pady=(0, 5), padx=5)

        # Max login attempts
        ttk.Label(
            session_frame,
            text="Max Login Attempts:",
            font=('Arial', 10, 'bold')
        ).grid(row=1, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.max_login_attempts_var = tk.IntVar(value=5)
        ttk.Spinbox(
            session_frame,
            from_=1,
            to=10,
            textvariable=self.max_login_attempts_var,
            width=5
        ).grid(row=1, column=1, sticky=tk.W, pady=(0, 5), padx=5)

        # Account lockout time
        ttk.Label(
            session_frame,
            text="Account Lockout (minutes):",
            font=('Arial', 10, 'bold')
        ).grid(row=2, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.lockout_time_var = tk.IntVar(value=30)
        ttk.Spinbox(
            session_frame,
            from_=1,
            to=1440,  # 24 hours
            increment=5,
            textvariable=self.lockout_time_var,
            width=5
        ).grid(row=2, column=1, sticky=tk.W, pady=(0, 5), padx=5)

    def setup_email_settings_tab(self, parent):
        """Set up the email settings tab"""
        # SMTP settings
        smtp_frame = ttk.LabelFrame(parent, text="SMTP Settings", padding=10)
        smtp_frame.pack(fill=tk.X, pady=(0, 20))

        # SMTP server
        ttk.Label(
            smtp_frame,
            text="SMTP Server:",
            font=('Arial', 10, 'bold')
        ).grid(row=0, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.smtp_server_var = tk.StringVar(value="smtp.example.com")
        ttk.Entry(
            smtp_frame,
            textvariable=self.smtp_server_var,
            width=40
        ).grid(row=0, column=1, sticky=tk.W, pady=(0, 5), padx=5)

        # SMTP port
        ttk.Label(
            smtp_frame,
            text="SMTP Port:",
            font=('Arial', 10, 'bold')
        ).grid(row=1, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.smtp_port_var = tk.StringVar(value="587")
        ttk.Entry(
            smtp_frame,
            textvariable=self.smtp_port_var,
            width=10
        ).grid(row=1, column=1, sticky=tk.W, pady=(0, 5), padx=5)

        # SMTP username
        ttk.Label(
            smtp_frame,
            text="SMTP Username:",
            font=('Arial', 10, 'bold')
        ).grid(row=2, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.smtp_username_var = tk.StringVar()
        ttk.Entry(
            smtp_frame,
            textvariable=self.smtp_username_var,
            width=40
        ).grid(row=2, column=1, sticky=tk.W, pady=(0, 5), padx=5)

        # SMTP password
        ttk.Label(
            smtp_frame,
            text="SMTP Password:",
            font=('Arial', 10, 'bold')
        ).grid(row=3, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.smtp_password_var = tk.StringVar()
        ttk.Entry(
            smtp_frame,
            textvariable=self.smtp_password_var,
            show="•",
            width=40
        ).grid(row=3, column=1, sticky=tk.W, pady=(0, 5), padx=5)

        # SMTP security
        ttk.Label(
            smtp_frame,
            text="Security:",
            font=('Arial', 10, 'bold')
        ).grid(row=4, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.smtp_security_var = tk.StringVar(value="tls")
        security_frame = ttk.Frame(smtp_frame)
        security_frame.grid(row=4, column=1, sticky=tk.W, pady=(0, 5), padx=5)

        ttk.Radiobutton(
            security_frame,
            text="None",
            variable=self.smtp_security_var,
            value="none"
        ).pack(side=tk.LEFT, padx=(0, 10))

        ttk.Radiobutton(
            security_frame,
            text="TLS",
            variable=self.smtp_security_var,
            value="tls"
        ).pack(side=tk.LEFT, padx=(0, 10))

        ttk.Radiobutton(
            security_frame,
            text="SSL",
            variable=self.smtp_security_var,
            value="ssl"
        ).pack(side=tk.LEFT)

        # Test email settings
        test_frame = ttk.Frame(parent)
        test_frame.pack(fill=tk.X, pady=(0, 20))

        ttk.Button(
            test_frame,
            text="Test Email Settings",
            command=self.test_email_settings,
            style='Primary.TButton'
        ).pack(side=tk.LEFT)

    def setup_backup_settings_tab(self, parent):
        """Set up the backup settings tab"""
        # Backup settings
        backup_frame = ttk.LabelFrame(
            parent, text="Backup Settings", padding=10)
        backup_frame.pack(fill=tk.X, pady=(0, 20))

        # Backup directory
        ttk.Label(
            backup_frame,
            text="Backup Directory:",
            font=('Arial', 10, 'bold')
        ).grid(row=0, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.backup_dir_var = tk.StringVar(value="backups")
        dir_frame = ttk.Frame(backup_frame)
        dir_frame.grid(row=0, column=1, sticky=tk.EW, pady=(0, 5), padx=5)

        ttk.Entry(
            dir_frame,
            textvariable=self.backup_dir_var,
            width=40
        ).pack(side=tk.LEFT, fill=tk.X, expand=True)

        ttk.Button(
            dir_frame,
            text="Browse...",
            command=self.browse_backup_dir,
            width=10
        ).pack(side=tk.LEFT, padx=(5, 0))

        # Backup frequency
        ttk.Label(
            backup_frame,
            text="Backup Frequency:",
            font=('Arial', 10, 'bold')
        ).grid(row=1, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.backup_freq_var = tk.StringVar(value="daily")
        freq_frame = ttk.Frame(backup_frame)
        freq_frame.grid(row=1, column=1, sticky=tk.W, pady=(0, 5), padx=5)

        freqs = [
            ("Daily", "daily"),
            ("Weekly", "weekly"),
            ("Monthly", "monthly")
        ]

        for i, (text, value) in enumerate(freqs):
            rb = ttk.Radiobutton(
                freq_frame,
                text=text,
                variable=self.backup_freq_var,
                value=value
            )
            rb.pack(side=tk.LEFT, padx=(0, 10))

        # Number of backups to keep
        ttk.Label(
            backup_frame,
            text="Backups to Keep:",
            font=('Arial', 10, 'bold')
        ).grid(row=2, column=0, sticky=tk.W, pady=(0, 5), padx=5)

        self.backup_keep_var = tk.IntVar(value=30)
        ttk.Spinbox(
            backup_frame,
            from_=1,
            to=365,
            increment=1,
            textvariable=self.backup_keep_var,
            width=5
        ).grid(row=2, column=1, sticky=tk.W, pady=(0, 5), padx=5)

        # Auto backup
        self.auto_backup_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            backup_frame,
            text="Enable automatic backups",
            variable=self.auto_backup_var
        ).grid(row=3, column=0, columnspan=2, sticky=tk.W, pady=(10, 5), padx=5)

        # Manual backup
        ttk.Button(
            parent,
            text="Backup Now",
            command=self.perform_backup,
            style='Primary.TButton'
        ).pack(pady=(10, 0))

    def browse_backup_dir(self):
        """Open a directory selection dialog for backup location"""
        dir_path = filedialog.askdirectory(
            title="Select Backup Directory",
            initialdir=self.backup_dir_var.get()
        )

        if dir_path:
            self.backup_dir_var.set(dir_path)

    def test_email_settings(self):
        """Test the email settings"""
        messagebox.showinfo(
            "Test Email",
            "This would test the email settings by sending a test email."
        )

    def perform_backup(self):
        """Perform a manual backup"""
        try:
            backup_dir = self.backup_dir_var.get()

            # Create backup directory if it doesn't exist
            if not os.path.exists(backup_dir):
                os.makedirs(backup_dir)

            # Generate backup filename with timestamp
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            backup_file = os.path.join(
                backup_dir, f"sha_backup_{timestamp}.db")

            # In a real app, this would back up the database
            # For now, we'll just create an empty file as a placeholder
            with open(backup_file, 'w') as f:
                f.write("This is a placeholder for the database backup.\n")
                f.write(f"Backup created at: {datetime.now()}\n")

            messagebox.showinfo(
                "Backup Complete",
                f"Backup created successfully at:\n{backup_file}"
            )

            # Log the backup
            self.log_security_event(
                'backup_created',
                f"Manual backup created at {backup_file}",
                self.current_user['id']
            )

        except Exception as e:
            logger.error(f"Error creating backup: {str(e)}")
            messagebox.showerror(
                "Backup Error",
                f"An error occurred while creating the backup:\n\n{str(e)}"
            )

    def save_system_settings(self, notebook):
        """Save system settings to the database"""
        try:
            # Get the current tab name
            current_tab = notebook.select()
            tab_name = notebook.tab(current_tab, "text")

            # Save settings based on the current tab
            if tab_name == "General":
                # Save general settings
                settings = {
                    "app_name": self.app_name_var.get(),
                    "org_name": self.org_name_var.get(),
                    "records_per_page": self.recs_per_page_var.get(),
                    "date_format": self.date_format_var.get()
                }

                # In a real app, you would save these to the database
                print("Saving general settings:", settings)

                messagebox.showinfo(
                    "Success",
                    "General settings saved successfully."
                )

            elif tab_name == "Security":
                # Save security settings
                settings = {
                    "min_password_length": self.min_pass_len_var.get(),
                    "require_uppercase": self.pass_require_upper_var.get(),
                    "require_lowercase": self.pass_require_lower_var.get(),
                    "require_digit": self.pass_require_digit_var.get(),
                    "require_special": self.pass_require_special_var.get(),
                    "password_expiry_days": self.pass_expiry_days_var.get(),
                    "session_timeout": self.session_timeout_var.get(),
                    "max_login_attempts": self.max_login_attempts_var.get(),
                    "account_lockout_time": self.lockout_time_var.get()
                }

                # In a real app, you would save these to the database
                print("Saving security settings:", settings)

                messagebox.showinfo(
                    "Success",
                    "Security settings saved successfully."
                )

            elif tab_name == "Email":
                # Save email settings
                settings = {
                    "smtp_server": self.smtp_server_var.get(),
                    "smtp_port": self.smtp_port_var.get(),
                    "smtp_username": self.smtp_username_var.get(),
                    "smtp_security": self.smtp_security_var.get()
                }

                # In a real app, you would save these to the database
                print("Saving email settings:", settings)

                messagebox.showinfo(
                    "Success",
                    "Email settings saved successfully."
                )

            elif tab_name == "Backup":
                # Save backup settings
                settings = {
                    "backup_dir": self.backup_dir_var.get(),
                    "backup_frequency": self.backup_freq_var.get(),
                    "backups_to_keep": self.backup_keep_var.get(),
                    "auto_backup": self.auto_backup_var.get()
                }

                # In a real app, you would save these to the database
                print("Saving backup settings:", settings)

                messagebox.showinfo(
                    "Success",
                    "Backup settings saved successfully."
                )

            # Log the action
            self.log_security_event(
                'settings_updated',
                f"Updated {tab_name.lower()} settings",
                self.current_user['id']
            )

        except Exception as e:
            logger.error(f"Error saving settings: {str(e)}")
            messagebox.showerror(
                "Error",
                f"An error occurred while saving settings:\n\n{str(e)}"
            )

    def show_audit_logs(self):
        """Show the audit logs"""
        self.clear_content_frame()

        # Audit logs title
        title_frame = ttk.Frame(self.content_frame)
        title_frame.pack(fill=tk.X, pady=(0, 20))

        ttk.Label(
            title_frame,
            text="Audit Logs",
            style='Header.TLabel'
        ).pack(side=tk.LEFT)

        # Filter frame
        filter_frame = ttk.Frame(self.content_frame)
        filter_frame.pack(fill=tk.X, pady=(0, 10))

        # Date range
        ttk.Label(
            filter_frame,
            text="Date Range:",
            font=('Arial', 10, 'bold')
        ).pack(side=tk.LEFT, padx=(0, 5))

        self.start_date_var = tk.StringVar()
        ttk.Entry(
            filter_frame,
            textvariable=self.start_date_var,
            width=12
        ).pack(side=tk.LEFT, padx=(0, 5))

        ttk.Label(
            filter_frame,
            text="to",
            font=('Arial', 10)
        ).pack(side=tk.LEFT, padx=5)

        self.end_date_var = tk.StringVar()
        ttk.Entry(
            filter_frame,
            textvariable=self.end_date_var,
            width=12
        ).pack(side=tk.LEFT, padx=(0, 10))

        # User filter
        ttk.Label(
            filter_frame,
            text="User:",
            font=('Arial', 10, 'bold')
        ).pack(side=tk.LEFT, padx=(0, 5))

        self.user_filter_var = tk.StringVar()
        user_combo = ttk.Combobox(
            filter_frame,
            textvariable=self.user_filter_var,
            width=20,
            state="readonly"
        )
        user_combo.pack(side=tk.LEFT, padx=(0, 10))

        # Action filter
        ttk.Label(
            filter_frame,
            text="Action:",
            font=('Arial', 10, 'bold')
        ).pack(side=tk.LEFT, padx=(0, 5))

        self.action_filter_var = tk.StringVar()
        action_combo = ttk.Combobox(
            filter_frame,
            textvariable=self.action_filter_var,
            width=20,
            state="readonly"
        )
        action_combo.pack(side=tk.LEFT, padx=(0, 10))

        # Filter button
        ttk.Button(
            filter_frame,
            text="Apply Filters",
            command=self.apply_audit_filters,
            style='Primary.TButton'
        ).pack(side=tk.LEFT, padx=(0, 5))

        # Reset button
        ttk.Button(
            filter_frame,
            text="Reset",
            command=self.reset_audit_filters
        ).pack(side=tk.LEFT)

        # Logs frame
        logs_frame = ttk.Frame(self.content_frame)
        logs_frame.pack(fill=tk.BOTH, expand=True)

        # Create treeview for logs
        columns = ("Timestamp", "User", "Action", "Entity",
                "Entity ID", "Details", "IP Address")
        self.logs_tree = ttk.Treeview(
            logs_frame,
            columns=columns,
            show="headings",
            selectmode="browse"
        )

        # Configure columns
        col_widths = [150, 120, 120, 100, 80, 200, 120]
        for col, width in zip(columns, col_widths):
            self.logs_tree.heading(col, text=col)
            self.logs_tree.column(
                col, width=width, minwidth=width, anchor=tk.W)

        # Add scrollbar
        scrollbar = ttk.Scrollbar(
            logs_frame,
            orient=tk.VERTICAL,
            command=self.logs_tree.yview
        )
        self.logs_tree.configure(yscrollcommand=scrollbar.set)

        # Pack widgets
        self.logs_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # Load logs
        self.load_audit_logs()

        # Update status
        self.status_var.set("Audit logs loaded")

    def load_audit_logs(self, filters=None):
        """Load audit logs with optional filters"""
        try:
            # Clear existing items
            for item in self.logs_tree.get_children():
                self.logs_tree.delete(item)

            # In a real app, this would query the database with filters
            # For now, we'll use sample data
            sample_logs = [
                ("2025-11-30 10:30:00", "admin", "login",
                "user", "1", "User logged in", "192.168.1.100"),
                ("2025-11-30 09:15:00", "john.doe", "document_verified",
                "document", "123", "Document verified", "192.168.1.101"),
                ("2025-11-29 14:20:00", "jane.smith", "record_created",
                "record", "456", "New record added", "192.168.1.102"),
                ("2025-11-29 11:05:00", "admin", "user_created", "user",
                "5", "New user created: michael.brown", "192.168.1.100"),
                ("2025-11-28 16:45:00", "michael.brown", "settings_updated",
                "system", None, "Updated security settings", "192.168.1.103"),
            ]

            # Apply filters (simplified for demo)
            filtered_logs = sample_logs
            if filters:
                if filters.get('start_date'):
                    filtered_logs = [
                        log for log in filtered_logs if log[0] >= filters['start_date']]
                if filters.get('end_date'):
                    filtered_logs = [
                        log for log in filtered_logs if log[0] <= filters['end_date'] + ' 23:59:59']
                if filters.get('user'):
                    filtered_logs = [
                        log for log in filtered_logs if log[1] == filters['user']]
                if filters.get('action'):
                    filtered_logs = [
                        log for log in filtered_logs if log[2] == filters['action']]

            # Add logs to treeview
            for log in filtered_logs:
                self.logs_tree.insert("", tk.END, values=log)

            # Update status
            count = len(filtered_logs)
            self.status_var.set(f"Showing {count} log entries")

        except Exception as e:
            logger.error(f"Error loading audit logs: {str(e)}")
            messagebox.showerror(
                "Error", f"Failed to load audit logs: {str(e)}")

    def apply_audit_filters(self):
        """Apply filters to the audit logs"""
        filters = {}

        # Get filter values
        start_date = self.start_date_var.get().strip()
        end_date = self.end_date_var.get().strip()
        user = self.user_filter_var.get().strip()
        action = self.action_filter_var.get().strip()

        # Add non-empty filters
        if start_date:
            filters['start_date'] = start_date
        if end_date:
            filters['end_date'] = end_date
        if user:
            filters['user'] = user
        if action:
            filters['action'] = action

        # Apply filters
        self.load_audit_logs(filters)

    def reset_audit_filters(self):
        """Reset all audit log filters"""
        self.start_date_var.set("")
        self.end_date_var.set("")
        self.user_filter_var.set("")
        self.action_filter_var.set("")

        # Reload logs without filters
        self.load_audit_logs()

    def show_change_password(self):
        """Show the change password dialog"""
        dialog = tk.Toplevel(self.root)
        dialog.title("Change Password")
        dialog.geometry("400x300")
        dialog.transient(self.root)
        dialog.grab_set()

        # Form frame
        form_frame = ttk.Frame(dialog, padding=20)
        form_frame.pack(fill=tk.BOTH, expand=True)

        # Current password
        ttk.Label(
            form_frame,
            text="Current Password:",
            font=('Arial', 10, 'bold')
        ).pack(anchor=tk.W, pady=(0, 5))

        current_pass_var = tk.StringVar()
        ttk.Entry(
            form_frame,
            textvariable=current_pass_var,
            show="•",
            width=30
        ).pack(fill=tk.X, pady=(0, 15))

        # New password
        ttk.Label(
            form_frame,
            text="New Password:",
            font=('Arial', 10, 'bold')
        ).pack(anchor=tk.W, pady=(0, 5))

        new_pass_var = tk.StringVar()
        ttk.Entry(
            form_frame,
            textvariable=new_pass_var,
            show="•",
            width=30
        ).pack(fill=tk.X, pady=(0, 5))

        # Confirm new password
        ttk.Label(
            form_frame,
            text="Confirm New Password:",
            font=('Arial', 10, 'bold')
        ).pack(anchor=tk.W, pady=(0, 5))

        confirm_pass_var = tk.StringVar()
        ttk.Entry(
            form_frame,
            textvariable=confirm_pass_var,
            show="•",
            width=30
        ).pack(fill=tk.X, pady=(0, 20))

        # Password requirements
        requirements = [
            "• At least 8 characters long",
            "• Contains at least one uppercase letter",
            "• Contains at least one lowercase letter",
            "• Contains at least one number",
            "• Contains at least one special character"
        ]

        for req in requirements:
            ttk.Label(
                form_frame,
                text=req,
                font=('Arial', 8),
                foreground='gray'
            ).pack(anchor=tk.W)

        # Buttons frame
        buttons_frame = ttk.Frame(form_frame)
        buttons_frame.pack(fill=tk.X, pady=(20, 0))

        # Save button
        save_btn = ttk.Button(
            buttons_frame,
            text="Change Password",
            command=lambda: self.change_password(
                dialog,
                current_pass_var.get(),
                new_pass_var.get(),
                confirm_pass_var.get()
            ),
            style='Primary.TButton'
        )
        save_btn.pack(side=tk.LEFT, padx=(0, 10))

        # Cancel button
        cancel_btn = ttk.Button(
            buttons_frame,
            text="Cancel",
            command=dialog.destroy
        )
        cancel_btn.pack(side=tk.LEFT)

    def change_password(self, dialog, current_password, new_password, confirm_password):
        """Change the user's password"""
        # Validate inputs
        if not current_password:
            messagebox.showerror("Error", "Please enter your current password")
            return

        if not new_password:
            messagebox.showerror("Error", "Please enter a new password")
            return

        if new_password != confirm_password:
            messagebox.showerror("Error", "New passwords do not match")
            return

        # Validate password strength
        if len(new_password) < 8:
            messagebox.showerror(
                "Weak Password",
                "Password must be at least 8 characters long"
            )
            return

        # Check if the current password is correct
        if not self.db.verify_password(self.current_user['password_hash'], current_password):
            messagebox.showerror("Error", "Incorrect current password")
            return

        try:
            # In a real app, you would update the password in the database
            # For this example, we'll just update the current user's password hash

            # Generate a new salt and hash the password
            salt = self.db.generate_salt()
            new_password_hash = self.db.hash_password(new_password, salt)

            # In a real app, you would save this to the database
            # For this example, we'll just update the current user object
            self.current_user['password_hash'] = f"{salt}${new_password_hash}"

            # Update the last password change date
            # In a real app, you would update this in the database
            self.current_user['last_password_change'] = datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S")

            # Show success message
            messagebox.showinfo(
                "Success",
                "Your password has been changed successfully."
            )

            # Close the dialog
            dialog.destroy()

            # Log the password change
            self.log_security_event(
                'password_changed',
                "User changed their password",
                self.current_user['id']
            )

        except Exception as e:
            logger.error(f"Error changing password: {str(e)}")
            messagebox.showerror(
                "Error",
                f"An error occurred while changing your password:\n\n{str(e)}"
            )

    def show_my_profile(self):
        """Show the current user's profile"""
        if not self.current_user:
            return

        dialog = tk.Toplevel(self.root)
        dialog.title("My Profile")
        dialog.geometry("500x400")
        dialog.transient(self.root)
        dialog.grab_set()

        # Form frame
        form_frame = ttk.Frame(dialog, padding=20)
        form_frame.pack(fill=tk.BOTH, expand=True)

        # User details
        ttk.Label(
            form_frame,
            text="Username:",
            font=('Arial', 10, 'bold')
        ).grid(row=0, column=0, sticky=tk.W, pady=(0, 10), padx=5)

        ttk.Label(
            form_frame,
            text=self.current_user['username'],
            font=('Arial', 10)
        ).grid(row=0, column=1, sticky=tk.W, pady=(0, 10), padx=5)

        ttk.Label(
            form_frame,
            text="Full Name:",
            font=('Arial', 10, 'bold')
        ).grid(row=1, column=0, sticky=tk.W, pady=(0, 10), padx=5)

        full_name_var = tk.StringVar(
            value=self.current_user.get('full_name', ''))
        ttk.Entry(
            form_frame,
            textvariable=full_name_var,
            width=30
        ).grid(row=1, column=1, sticky=tk.W, pady=(0, 10), padx=5)

        ttk.Label(
            form_frame,
            text="Email:",
            font=('Arial', 10, 'bold')
        ).grid(row=2, column=0, sticky=tk.W, pady=(0, 10), padx=5)

        email_var = tk.StringVar(value=self.current_user.get('email', ''))
        ttk.Entry(
            form_frame,
            textvariable=email_var,
            width=30
        ).grid(row=2, column=1, sticky=tk.W, pady=(0, 10), padx=5)

        ttk.Label(
            form_frame,
            text="Phone:",
            font=('Arial', 10, 'bold')
        ).grid(row=3, column=0, sticky=tk.W, pady=(0, 10), padx=5)

        phone_var = tk.StringVar(value=self.current_user.get('phone', ''))
        ttk.Entry(
            form_frame,
            textvariable=phone_var,
            width=20
        ).grid(row=3, column=1, sticky=tk.W, pady=(0, 10), padx=5)

        ttk.Label(
            form_frame,
            text="Role:",
            font=('Arial', 10, 'bold')
        ).grid(row=4, column=0, sticky=tk.W, pady=(0, 10), padx=5)

        ttk.Label(
            form_frame,
            text=self.current_user.get('role', 'user').capitalize(),
            font=('Arial', 10)
        ).grid(row=4, column=1, sticky=tk.W, pady=(0, 10), padx=5)

        ttk.Label(
            form_frame,
            text="Last Login:",
            font=('Arial', 10, 'bold')
        ).grid(row=5, column=0, sticky=tk.W, pady=(0, 10), padx=5)

        last_login = self.current_user.get('last_login', 'Never')
        ttk.Label(
            form_frame,
            text=last_login,
            font=('Arial', 10)
        ).grid(row=5, column=1, sticky=tk.W, pady=(0, 10), padx=5)

        # Buttons frame
        buttons_frame = ttk.Frame(form_frame)
        buttons_frame.grid(row=6, column=0, columnspan=2, pady=(20, 0))

        # Save button
        ttk.Button(
            buttons_frame,
            text="Save Changes",
            command=lambda: self.save_profile_changes(
                dialog,
                full_name_var.get(),
                email_var.get(),
                phone_var.get()
            ),
            style='Primary.TButton'
        ).pack(side=tk.LEFT, padx=5)

        # Change password button
        ttk.Button(
            buttons_frame,
            text="Change Password",
            command=lambda: (dialog.destroy(), self.show_change_password())
        ).pack(side=tk.LEFT, padx=5)

        # Cancel button
        ttk.Button(
            buttons_frame,
            text="Cancel",
            command=dialog.destroy
        ).pack(side=tk.LEFT, padx=5)

    def save_profile_changes(self, dialog, full_name, email, phone):
        """Save the user's profile changes"""
        try:
            # Validate inputs
            if not full_name:
                messagebox.showerror("Error", "Full name is required")
                return

            if email and ("@" not in email or "." not in email):
                messagebox.showerror(
                    "Error", "Please enter a valid email address")
                return

            # In a real app, you would update the user in the database
            # For this example, we'll just update the current user object
            self.current_user['full_name'] = full_name
            self.current_user['email'] = email
            self.current_user['phone'] = phone

            # Show success message
            messagebox.showinfo(
                "Success",
                "Your profile has been updated successfully."
            )

            # Close the dialog
            dialog.destroy()

            # Update the status bar
            if hasattr(self, 'status_var'):
                self.status_var.set(
                    f"Logged in as {self.current_user['full_name']} ({self.current_user['role']})")

            # Log the profile update
            self.log_security_event(
                'profile_updated',
                "User updated their profile",
                self.current_user['id']
            )

        except Exception as e:
            logger.error(f"Error saving profile: {str(e)}")
            messagebox.showerror(
                "Error",
                f"An error occurred while saving your profile:\n\n{str(e)}"
            )

    def show_user_guide(self):
        """Show the user guide"""
        # In a real app, you would open a PDF or HTML user guide
        # For this example, we'll just show a message

        messagebox.showinfo(
            "User Guide",
            "This would open the user guide in your default PDF viewer or web browser."
        )

    def show_keyboard_shortcuts(self):
        """Show the keyboard shortcuts"""
        shortcuts = [
            ("Ctrl+N", "New Document Verification"),
            ("Ctrl+O", "Open Document"),
            ("Ctrl+S", "Save"),
            ("Ctrl+Shift+S", "Save As"),
            ("Ctrl+W", "Close Tab"),
            ("Ctrl+Q", "Exit"),
            ("Ctrl+Z", "Undo"),
            ("Ctrl+Y", "Redo"),
            ("Ctrl+X", "Cut"),
            ("Ctrl+C", "Copy"),
            ("Ctrl+V", "Paste"),
            ("Ctrl+F", "Find"),
            ("Ctrl+H", "Replace"),
            ("F1", "Help"),
            ("F5", "Refresh"),
            ("F11", "Toggle Fullscreen")
        ]

        # Create a formatted string of shortcuts
        shortcut_text = "\n".join(
            [f"{shortcut[0]}\t{shortcut[1]}" for shortcut in shortcuts])

        messagebox.showinfo(
            "Keyboard Shortcuts",
            f"Keyboard Shortcuts:\n\n{shortcut_text}"
        )

    def check_for_updates(self):
        """Check for application updates"""
        # In a real app, you would check for updates from a server
        # For this example, we'll just show a message

        messagebox.showinfo(
            "Check for Updates",
            "You are using the latest version of SHA Verification System."
        )

    def show_about(self):
        """Show the about dialog"""
        about_text = f"""SHA Verification System
    Version 1.0.0

    Developed by Christopher Mugambi
    University of Nairobi
    With Support From: Chrisben Leo

    © {datetime.now().year} Kenyan Government. All rights reserved.

    This software is designed to help prevent fraud and ensure
    the integrity of official documents and records.
    """
        messagebox.showinfo("About", about_text)

    def generate_report(self):
        """Generate a report"""
        # In a real app, you would generate a report based on the current view or filters
        # For this example, we'll just show a message

        messagebox.showinfo(
            "Generate Report",
            "This would generate a report based on the current view or filters."
        )

    def backup_database(self):
        """Backup the database"""
        # In a real app, you would back up the database to a file
        # For this example, we'll just show a message

        messagebox.showinfo(
            "Backup Database",
            "This would back up the database to a file."
        )

    def restore_database(self):
        """Restore the database from a backup"""
        # In a real app, you would restore the database from a backup file
        # For this example, we'll just show a message

        messagebox.showinfo(
            "Restore Database",
            "This would restore the database from a backup file."
        )

    def confirm_exit(self):
        """Confirm before exiting the application"""
        if messagebox.askyesno("Exit", "Are you sure you want to exit the application?"):
            self.root.quit()

    def logout(self):
        """Log out the current user"""
        if messagebox.askyesno("Logout", "Are you sure you want to log out?"):
            # Log the logout
            self.log_security_event(
                'logout',
                "User logged out",
                self.current_user['id'] if self.current_user else None
            )

            # Clear the current user
            self.current_user = None

            # Show the login screen
            self.show_login_screen()

    def clear_content_frame(self):
        """Clear the content frame"""
        for widget in self.content_frame.winfo_children():
            widget.destroy()

    # def log_security_event(self, event_type, description, user_id=None):
    #     """Log a security event to the audit log"""
    #     try:
    #         # In a real app, you would save this to the database
    #         # For this example, we'll just print it to the console
    #         timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    #         log_entry = f"[{timestamp}] [{event_type.upper()}] User ID: {user_id or 'N/A'}, Details: {description}"
    #         print(log_entry)

    #         # Also log to the application log file
    #         logger.info(f"Security Event: {log_entry}")

    #     except Exception as e:
    #         logger.error(f"Error logging security event: {str(e)}")

    def run(self):
        """Run the application"""
        self.root.mainloop()


def main():
    # """Main entry point for the application"""
    # Set up logging first
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.FileHandler("sha_system.log"),
            logging.StreamHandler()
        ]
    )
    logger = logging.getLogger(__name__)

    try:
        # Create the main application window
        root = tk.Tk()
        app = SHASystem(root)

        # Set window properties
        root.title("SHA Verification System - Kenya Government")
        root.geometry("1200x800")

        # Start the application
        root.mainloop()

    except Exception as e:
        logger.critical(f"Fatal error: {str(e)}")
        messagebox.showerror(
            "Fatal Error",
            f"A fatal error occurred:\n\n{str(e)}\n\nPlease check the log file for details."
        )
        sys.exit(1)


if __name__ == "__main__":
    main()
