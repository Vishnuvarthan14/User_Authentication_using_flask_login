from flask import Flask,redirect,render_template,request,session,flash,url_for,jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager,login_required,UserMixin,login_user,logout_user
from flask_mail import Mail,Message
from werkzeug.security import generate_password_hash,check_password_hash
from dotenv import load_dotenv
from datetime import datetime,timedelta
import os
import random

load_dotenv()

app= Flask(__name__)

app.config['SECRET_KEY'] = os.getenv('SECRET_KEY')
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URI')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
login = LoginManager(app)

app.config['MAIL_SERVER']=os.getenv('MAIL_SERVER')
app.config['MAIL_PORT']=os.getenv('MAIL_PORT')
app.config['MAIL_USE_TLS']=os.getenv('MAIL_USE_TLS')
app.config['MAIL_USERNAME']=os.getenv('MAIL_USERNAME')
app.config['MAIL_PASSWORD']=os.getenv('MAIL_PASSWORD')

mail=Mail(app)
login.login_view='login'

class User_Details(db.Model,UserMixin):
    id = db.Column(db.Integer , primary_key = True)
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(100),nullable=False)
    password = db.Column(db.String(50),nullable=False)

    def __repr__(self):
        return f"id={self.id} name={self.name} email = {self.email} password = {self.password}"

@login.user_loader
def load_user(user_id):
    return User_Details.query.get(int(user_id))

@app.route('/')
def index():
    return redirect(url_for('register'))

@login_required
@app.route('/register',methods=['GET','POST'])
def register():
    if(request.method == 'POST'):
        user_name = request.form['user_name']
        user_email = request.form['user_mail']
        user_password = request.form['user_password']
        hashed_password = generate_password_hash(user_password)

        user = User_Details.query.filter_by(name=user_name).first()
        if user:
            flash('User ALready Exist')
            return render_template('register.html',data='User Already Exists!')
        
        data = User_Details(name=user_name,email=user_email,password=hashed_password)
        db.session.add(data)
        db.session.commit()
        flash('Registration Successfull')
        return redirect(url_for('login'))
    
    return render_template('register.html') 

@app.route('/get',methods = ['GET'])
def get():
    datas = User_Details.query.all()
    processed =[]
    for data in datas:
        processed.append({
            'user_id': data.id,
            'user_name': data.name,
            'user_mail': data.email,
            'user_password': data.password
        })
    return jsonify(processed)

@app.route('/login',methods=['GET','POST'])
def login():

    if request.method == 'POST':
        user_email = request.form['user_mail']
        user_password = request.form['user_password']

        user = User_Details.query.filter_by(email = user_email).first()
        if user and check_password_hash(user.password,user_password):
            login_user(user)
            flash('Login Successful')
            return redirect(url_for('home'))
        else:
            return render_template('login.html',data='Invalid Credentials')
    return render_template('login.html')

@app.route('/forget',methods=['GET','POST'])
def forget():
    if request.method == 'POST':
        user_email = request.form['user_mail']

        if mail is None:
            return render_template('forget.html',data = 'Enter the Email-ID')
        
        otp = str(random.randint(100000,999999))
        session['email']=user_email
        session['otp'] = otp
        session['otp_time'] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        msg = Message('Your Verification Code',
                      sender=app.config['MAIL_USERNAME'],
                      recipients=[user_email])
        msg.body=f"Your Verification Code id {otp}"

        mail.send(msg)
        return redirect(url_for('validate'))
    return render_template('forget.html')


@app.route('/validate',methods=['GET','POST'])
def validate():
    if request.method == 'POST':
        otp = request.form.get('user_OTP')

        otp_time = datetime.strptime(session.get('otp_time'),"%Y-%m-%d %H:%M:%S")
        if datetime.now()-otp_time> timedelta(minutes=5):
            session.pop('otp',None)
            session.pop('otp_time',None)
            return render_template('forget.html',data="Your OTP EXPIRED")

        if otp == session.get('otp'):
            session.pop('otp', None)
            return redirect(url_for('change'))
        return render_template('forget.html',data ='Invalid OTP')
    return render_template('forget.html')

@app.route('/change',methods=['POST','GET'])
def change():
    if request.method == 'POST':
        new_pass = request.form['new_pass']
        hashed = generate_password_hash(new_pass)
        user=User_Details.query.filter_by(email = session.get('email')).first()
        if user is None:
            return redirect('register.html',data='No such User')
        
        user.password = hashed
        db.session.commit()
        session.pop('email', None)
        return redirect(url_for('login'))
    return render_template('change_password.html')

@login_required
@app.route('/home')
def home():
    return render_template('home.html')

if __name__=='__main__':
    with app.app_context():
        db.create_all() 
    app.run(debug=True)