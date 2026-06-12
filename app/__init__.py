import os
from flask import Flask, redirect, url_for
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager

db = SQLAlchemy()
login_manager = LoginManager()

def create_app():
    app = Flask(__name__)
    
    # Configuration
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///securescan.db'
    app.config['SECRET_KEY'] = 'securescan-ai-secret-key-12345!'
    
    # Initialize extensions
    db.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = 'auth.login'
    login_manager.login_message_category = 'info'
    
    # Import blueprints
    from app.routes.auth import auth as auth_blueprint
    from app.routes.dashboard import dashboard as dashboard_blueprint
    from app.routes.scanner import scanner as scanner_blueprint
    from app.routes.reports import reports as reports_blueprint
    
    # Register blueprints
    app.register_blueprint(auth_blueprint)
    app.register_blueprint(dashboard_blueprint)
    app.register_blueprint(scanner_blueprint)
    app.register_blueprint(reports_blueprint)
    
    # Root route redirect
    @app.route('/')
    def index():
        return redirect(url_for('auth.login'))
        
    # User loader callback
    from app.models import User
    @login_manager.user_loader
    def load_user(user_id):
        return User.query.get(int(user_id))
        
    # Create tables
    with app.app_context():
        db.create_all()
        
    return app
