from flask import Flask, Blueprint, render_template, redirect, url_for, request, flash
from werkzeug.security import generate_password_hash, check_password_hash
from flask_security import login_required
from flask_security.utils import login_user, logout_user
import logging
 
from .models import User
from . import db, user_datastore
 
auth = Blueprint('auth', __name__, url_prefix='/security')
 
@auth.route('/login')
def login():
    return render_template('security/login.html')
 
@auth.route('/login', methods=['POST'])
def login_post():
    email = request.form.get('email')
    password = request.form.get('password')
    remember = True if request.form.get('remember') else False
 
    user = User.query.filter_by(email=email).first()
 
    if not user or not check_password_hash(user.password, password):
        logging.warning(f"Intento fallido de login - Email: {email}")
        flash('El correo o la contraseña son incorrectos')
        return redirect(url_for('auth.login'))
   
    login_user(user, remember=remember)

    logging.info(f"Login exitoso - ID: {user.id}, Email: {user.email}")
 
    return redirect(url_for('main.profile'))
 
@auth.route('/register')
def register():
    return render_template('security/register.html')
 
@auth.route('/register', methods=['POST'])
def register_post():
    from uuid import uuid4
 
    email = request.form.get('email')
    password = request.form.get('password')
    name = request.form.get('name')
 
    user = User.query.filter_by(email=email).first()
 
    if user:
        logging.warning(f"Intento de registro con correo existente: {email}")
        flash('Ese correo electronico ya existe')
        return redirect(url_for('auth.register'))
   
    new_user = user_datastore.create_user(
        name=name,
        email=email,
        password=generate_password_hash(password, method='pbkdf2:sha256'),
        fs_uniquifier=str(uuid4())
    )

    db.session.commit()
    logging.info(f"Nuevo usuario registrado - ID: {new_user.id}, Email: {new_user.email}")
 
    return redirect(url_for('auth.login'))
 
@auth.route('/logout')
@login_required
def logout():
    logging.info("Usuario cerró sesión")
    logout_user()
    return redirect(url_for('main.index'))
