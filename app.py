import hmac
import ipaddress
import hashlib
import base64
import gzip
import hashlib
from io import BytesIO
import json
import random
import re
import shutil
import secrets
import string
import subprocess
import schedule
import sqlite3
import threading
import time
from flask import Flask, Request, render_template, make_response, jsonify, request, redirect, abort, send_from_directory
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from flask_bcrypt import Bcrypt
import os
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from urllib.parse import parse_qs, unquote
from datetime import datetime, timedelta, timezone
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.sql import func
from werkzeug.middleware.proxy_fix import ProxyFix
import discord_webhook

parser = argparse.ArgumentParser()
parser.add_argument('--port', type=int, default=5000)
parser.add_argument('--debug', action='store_true')

args, _ = parser.parse_known_args()

app = Flask(__name__)

TRUSTED_PROXIES = int(os.environ.get("TRUSTED_PROXIES", 1))
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=TRUSTED_PROXIES, x_proto=TRUSTED_PROXIES)

app.config.update(
	MAX_CONTENT_LENGTH=1024 * 1024,
	SESSION_COOKIE_NAME="admin_session",
	SESSION_COOKIE_SAMESITE="Strict",
	SESSION_COOKIE_SECURE=not args.debug,
	REMEMBER_COOKIE_NAME="admin_remember",
	REMEMBER_COOKIE_SAMESITE="Strict",
	REMEMBER_COOKIE_SECURE=not args.debug,
)

bcrypt = Bcrypt(app)

login_manager = LoginManager(app)
login_manager.login_view = '/'


class Base(DeclarativeBase):
  pass
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///cardwarskingdom.db"
db = SQLAlchemy(model_class=Base)
db.init_app(app)

badcharaters = ['/', '\\', ':', '*', '?', '"', '<', '>', '|', ";", "%", "^", "&", "(", ")", "{", "}", "[", "]", ".", ",", "'", "`", "!", "$", "#", "@", "+", "="]

MAINTENANCE_FILE = "data/persist/maintenance"

@app.route("/static/version.txt")
def PersistVersion():
	with open("data/persist/version.txt", "r") as f:
		pc_version = f.read()
  
	data = {
		"maintenance_mode": "yes" if os.path.exists(MAINTENANCE_FILE) else "no",
		"message": "Card Wars Kingdom is currently undergoing maintenance.\n\nPlease try again later.",
		"icon": "",
		"clickable": "yes",
		"android_version": pc_version,
		"version": pc_version,
		"android_url": "https://github.com/shishkabob27/CardWarsKingdom/releases",
		"pc_url": "https://github.com/shishkabob27/CardWarsKingdom/releases",
	}
	return json.dumps(data)

class AdminActivity(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    time = db.Column(db.Integer, nullable=False, default=int(time.time()))
    message = db.Column(db.String(8192), nullable=True)

webhook_sender = ThreadPoolExecutor(max_workers=1)
webhook_slots = threading.BoundedSemaphore(20)

def DiscordWebhookMessage(message):
    
	newActivity = AdminActivity(
		time=int(time.time()),
		message=message
	)
	db.session.add(newActivity)
	db.session.commit()
    
	#check if the file exists
	if not os.path.exists("discordwebhookurl"):
		return
	if not webhook_slots.acquire(blocking=False):
		Log("admin", "Too many webhook messages waiting, not sent: " + message)
		return
	webhook_sender.submit(SendWebhook, message)

def SendWebhook(message):
	try:
		with open("discordwebhookurl", "r") as f:
			url = f.read()
		webhook = discord_webhook.DiscordWebhook(url=url, content=message, timeout=5)
		webhook.execute()
	except Exception:
		Log("admin", "Failed to send webhook message: " + message)
	finally:
		webhook_slots.release()
 
class Admin(UserMixin, db.Model):
	username: Mapped[str] = mapped_column(db.String(80), primary_key=True, unique=True, nullable=False)
	password: Mapped[str] = mapped_column(db.String(80), nullable=False)
	rank: Mapped[int] = mapped_column(db.Integer, nullable=False)
 
	def get_id(self):
		return str(self.username)
 
@login_manager.user_loader
def load_user(user_id):
	return Admin.query.get(user_id)
 
LOGIN_ATTEMPTS = 10
LOGIN_WINDOW = 15 * 60

class LoginAttempt(db.Model):
	id = db.Column(db.Integer, primary_key=True)
	ip = db.Column(db.String(80), nullable=False, index=True)
	time = db.Column(db.Integer, nullable=False)

def TooManyLogins(ip):
	now = int(time.time())
	LoginAttempt.query.filter(LoginAttempt.time < now - LOGIN_WINDOW).delete()
	blocked = LoginAttempt.query.filter_by(ip=ip).count() >= LOGIN_ATTEMPTS
	if not blocked:
		db.session.add(LoginAttempt(ip=ip, time=now))
	db.session.commit()
	return blocked

#The pages admin_base.html only shows to rank 0
@app.before_request
def CheckAdminRank():
	if request.path.startswith(("/admin/versions", "/admin/server", "/admin/maintenance", "/admin/createadmin")):
		if not isAdmin(current_user) or current_user.rank != 0:
			abort(404)

@app.route("/admin", methods=['GET', 'POST'])
def AdminPage():
    
    #create an admin account if one doesn't exist
	if not Admin.query.first():
		randompassword = ''.join(random.choices(string.ascii_letters + string.digits, k=24))
		newAdmin = Admin(username="admin", password=bcrypt.generate_password_hash(randompassword).decode('utf-8'), rank=0)
		db.session.add(newAdmin)
		db.session.commit()
		Log("server", "Created admin account")

		print("--------------------------------")
		print(f"Admin account created! Username: admin, Password: {randompassword}")
		print("--------------------------------")
    
	if request.method == 'GET':
		if current_user.is_authenticated:
			if not isAdmin(current_user):
				return abort(404)
			return redirect("/admin/home")
		else:
			return render_template('admin_login.html')
	if request.method == 'POST':
		ip = IPFromRequest(request)
		if TooManyLogins(ip):
			return make_response("Too many attempts, try again later!", 429)
		username = request.form['username'].strip()
		password = request.form['password']
		db_user = Admin.query.filter_by(username=username).first()
		if db_user is None:
			return make_response("Invalid Username or Password!", 400)
		if not bcrypt.check_password_hash(db_user.password, password):
			return make_response("Invalid Password or Username!", 400)
		LoginAttempt.query.filter_by(ip=ip).delete()
		db.session.commit()
		login_user(db_user, remember=True)
		return redirect("/admin")

def isAdmin(user):
	if not user.is_authenticated:
		return False
	db_user = Admin.query.filter_by(username=user.username).first()
	return db_user is not None

@login_required
@app.route("/admin/home")
def AdminHome():
	if not isAdmin(current_user):
		return abort(404)

	adminActivity = AdminActivity.query.order_by(AdminActivity.time).all()
	#convert time
	for log in adminActivity:
		log.time = datetime.fromtimestamp(log.time, tz=timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
  
	#reverse list
	adminActivity.reverse()
		
	return render_template('admin_home.html', Activity=adminActivity)

@login_required
@app.route("/admin/versions" , methods=['GET', 'POST'])
def AdminVersions():
	if not isAdmin(current_user):
		return abort(404)

	if request.method == 'GET':
		return render_template('admin_versions.html' , pc_version=open("data/persist/version.txt", "r").read())
	elif request.method == 'POST':
		form = request.form
		form = {k: v[0] if len(v) == 1 else v for k, v in form.items()}
  
		if "pc_version" not in form or form["pc_version"] == "":
			return make_response("Invalid PC version!", 400)

		#update version.txt
		with open("data/persist/version.txt", "w") as f:
			f.write(form["pc_version"])
  
		return redirect("/admin/versions")

@login_required
@app.route("/admin/server")
def AdminServer():
	if not isAdmin(current_user):
		return abort(404)

	#create backup folder if it doesn't exist
	if not os.path.exists("backup"):
		os.makedirs("backup")
 
	#get last backup in folder
	last_backup_time = 0
	last_backup_file = ""
	for file in os.listdir("backup"):
		if file.endswith(".zip"):
			file_time = int(file.replace(".zip", "").replace("-", "").replace("_", ""))
			if file_time > last_backup_time:
				last_backup_time = file_time
				last_backup_file = file.replace(".zip", "")
   
	if last_backup_file == "":
		last_backup = "Never"
	else:
		last_backup = time_ago_string(datetime.strptime(last_backup_file, "%Y-%m-%d_%H-%M-%S"))
    
	return render_template('admin_server.html', last_backup=last_backup)

def time_ago_string(date_time):
    now = datetime.now()
    time_difference = now - date_time

    # Extracting hours and minutes
    hours = time_difference.seconds // 3600
    minutes = (time_difference.seconds // 60) % 60

    if time_difference.days > 0:
        return f"{time_difference.days} days ago"
    elif hours > 0:
        return f"{hours} {'hour' if hours == 1 else 'hours'} ago"
    elif minutes > 0:
        return f"{minutes} {'minute' if minutes == 1 else 'minutes'} ago"
    else:
        return f"{time_difference.seconds} seconds ago"
    
@login_required
@app.route("/admin/server/backup")
def AdminBackup():
	if not isAdmin(current_user):
		return abort(404)

	backup = Backup()
	if not backup:
		return make_response("Failed to backup", 400)
	return redirect("/admin/server")

@login_required
@app.route("/admin/server/pull")
def AdminGitPull():
	if not isAdmin(current_user):
		return abort(404)

	Log("admin", current_user.username + " pulled from git.")
	
	#Git pull and return response
	output = subprocess.check_output(["git", "pull"])
 
	Log("admin", "Pulled from git. Output: " + output.decode("utf-8"))
 
	#TODO: restart server
	
	return make_response(output.decode("utf-8"), 200)

@login_required
@app.route("/admin/createadmin", methods=['GET', 'POST'])
def AdminCreateAdmin():
	if not isAdmin(current_user):
		return abort(404)

	if request.method == 'GET':
		return render_template('admin_createadmin.html')
	if request.method == 'POST':
		username = request.form['username'].strip()
		rank = request.form['rank']
		if username == "" or db.session.get(Admin, username) is not None:
			return make_response("That username is empty or already taken!", 400)
  
		#create random password
		password = secrets.token_urlsafe(24)
		new_admin = Admin(username=username, password=bcrypt.generate_password_hash(password).decode('utf-8'), rank=int(rank))
		db.session.add(new_admin)
		db.session.commit()

		Log("admin", current_user.username + " created admin: " + username + " with rank: " + rank)
		return "Admin created! Username: " + username + " Password: " + password

@login_required
@app.route("/admin/players")
def AdminPlayers():
	if not isAdmin(current_user):
		return abort(404)

	players = Player.query.all()
	
	#convert player to dict
	players = [player.as_dict() for player in players]
 
	#remove any players that do not have a multiplayer name
	players = [player for player in players if player["game"] != None and player["leader_level"] != None]
 
	#remove any player that is banned
	players = [player for player in players if not IsUserBanned(player["username"])]
	
	for player in players:
		player["last_online"] = datetime.fromtimestamp(player["last_online"], tz=timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
  
		#if player's multiplayer name is empty, attempt to get it from their game
		if player["multiplayer_name"] == None:
			player["multiplayer_name"] = GetNameFromSave(player["game"])

	sortQuery = request.args.get('sort')
 
	if sortQuery is not None:
		players = sorted(players, key=lambda player: player[sortQuery], reverse=True)
	else:
		players = players[::-1]
	
	return render_template('admin_players.html', players=players, player_count=len(players))

def GetNameFromSave(save):
    
	try:
		game = DecryptGameData(save)
	except Exception:
		return None
	if game is None:
		return None
	return game["MultiplayerPlayerName"]

@login_required
@app.route("/admin/players/<player>")
def AdminPlayer(player):
	if not isAdmin(current_user):
		return abort(404)

	player = Player.query.filter_by(username=player).first()
 
	if player is None:
		return make_response("No player found!", 404)

	player = player.as_dict()
 
	player["last_online"] = datetime.fromtimestamp(player["last_online"], tz=timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
	
	game = None
	try:
		game = DecryptGameData(player["game"])
		if player["multiplayer_name"] == None:
			player["multiplayer_name"] = game["MultiplayerPlayerName"]
	except Exception:
		Log("admin", "Failed to decrypt player game data for player: " + player["username"])
		game = None   
 
	if game is None:
		return render_template('admin_player.html', player=player, is_banned=IsUserBanned(player["username"])) 

	battle_history = game["BattleHistory"]
	battle_history.sort(key=lambda x: x["recordTime"])
	
	for battle in battle_history:
		battle["recordTime"] = datetime.fromtimestamp(battle["recordTime"], tz=timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
  
	#fix device name
	if player["devicename"] is not None:
		player["devicename"] = re.sub(r'%[0-9A-Fa-f]{2}', lambda m: chr(int(m.group(0)[1:], 16)), player["devicename"])
  
	Inventory = game["Inventory"]
	
	#remove all items that are not creatures
	if Inventory is not None:
		Inventory = [item for item in Inventory if item["_T"] == "CR"]
 
	return render_template('admin_player.html', player=player, is_banned=IsUserBanned(player["username"]), SoftCurrency=game["SoftCurrency"], HardCurrency=int(game["PaidHardCurrency"]) + int(game["FreeHardCurrency"]), PvpCurrency=game["PvpCurrency"], InstalledDate=datetime.fromtimestamp(game["InstalledDate"], tz=timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC'), PVPBanned=bool(game["Zxcvbnm"]), MultiplayerLevel=game["MultiplayerLevel"], InventorySpace=game["InventorySpace"], BattleHistory=battle_history, DeviceName=player["devicename"], Inventory=Inventory)

@login_required
@app.route("/admin/players/<player>/game")
def AdminPlayerGame(player):
	if not isAdmin(current_user):
		return abort(404)

	player = Player.query.filter_by(username=player).first()
 
	if player is None:
		return make_response("No player found!", 404)

	player = player.as_dict()
 
	try:
		game = DecryptGameData(player["game"])
		if game is not None:
			game = json.dumps(game, ensure_ascii=False)
	except Exception: #save is most likely not encrypted
		game = player["game"]

 
	if game is None:
		return make_response("No game found!", 404)

	return render_template('admin_player_game.html', game=game, player_id=player["username"])

@login_required
@app.route("/admin/players/<player>/game/edit", methods=['POST'])
def AdminPlayerGameEdit(player):
	if not isAdmin(current_user):
		return abort(404)

	player = Player.query.filter_by(username=player).first()
 
	if player is None:
		return make_response("No player found!", 404)

	#get game from post
	try:
		game = json.loads(request.form['player_game'])
	except ValueError as e:
		return make_response("Save not changed, invalid JSON: " + str(e), 400)
	if not isinstance(game, dict):
		return make_response("Save not changed, it has to be a JSON object", 400)

	#update game
	player.game = EncryptGameData(player.username, game)
	db.session.commit()
 
	Log("admin", current_user.username + " edited game data for player: " + player.username)
 
	return redirect("/admin/players/" + player.username)

#Same format the game uploads, so both DecryptGameData and the game can read it
def EncryptGameData(username, game):
	data = json.dumps(game, ensure_ascii=False, separators=(',', ':')).encode("utf-8")
	return f"username={username}&data=".encode("utf-8") + base64.b64encode(gzip.compress(data))

MAX_UNPACKED_SAVE = 16 * 1024 * 1024

def DecryptGameData(game:str):
	if game is None or game == b"" or game == b" ":
		return None
    #Decrypt
	input_data = game
	input_str = input_data.decode("utf-8")
	index = input_str.find("&data=")
	encoded_data = input_str[index + 6 :]
	array = base64.b64decode(encoded_data)
	try:
		with gzip.GzipFile(fileobj=BytesIO(array), mode='rb') as gz:
			decoded_data = gz.read(MAX_UNPACKED_SAVE).decode("utf-8")
	except Exception:
		Log("admin", "Failed to decrypt game data")
		return None

	#attempt to clean json
	decoded_data = decoded_data.replace(',}', '}').replace(',],', '],').replace(',]', ']').replace(',,', ',')

	return json.loads(decoded_data)

@login_required
@app.route("/admin/players/<player>/<action>")
def AdminPlayerAction(player, action):
	if not isAdmin(current_user):
		return abort(404)

	if action == "ban" and db.session.get(Player, player) is None:
		return make_response("No player found!", 404)

	Log("admin", current_user.username + " performed " + action + " on " + player)
		
	if action == "ban":
		#check if player id is in banlist, if not, add it
		if not IsUserBanned(player):
			newban = Bans(username=player, bantype="userid", author=current_user.username, time=int(time.time()))
			db.session.add(newban)
			db.session.commit()
	elif action == "unban":
		#check if player id is in banlist, if yes, remove it
		if IsUserBanned(player):
			player_check = Bans.query.filter_by(username=player).first()
			db.session.delete(player_check)
			db.session.commit()
	else:
		return make_response("Invalid action!", 400)

	DiscordWebhookMessage(current_user.username + " performed " + action + " on ID: " + player)
	return redirect("/admin/players/" + player)

def SystemBan(username):
	Log("admin", "SYSTEM BANNED " + username)
	if not IsUserBanned(username):
		newban = Bans(username=username, bantype="userid", author="SYSTEM", time=int(time.time()))
		db.session.add(newban)
		db.session.commit()
		DiscordWebhookMessage("SYSTEM performed ban on ID: " + username)

@login_required
@app.route("/admin/ipban/<ip>/unban")
def AdminIPBan(ip):
	if not isAdmin(current_user):
		return abort(404)

	Log("admin", current_user.username + " performed unban on " + ip)
	
	Bans.query.filter_by(username=ip).delete()
	db.session.commit()
 
	DiscordWebhookMessage(current_user.username + " performed unban on IP: " + ip)
	return redirect("/admin/bannedips")
  
@login_required
@app.route("/admin/ipban", methods=['POST'])
def AdminIPBanAction():
	if not isAdmin(current_user):
		return abort(404)

	try:
		ip = str(ipaddress.ip_address(request.form['ip'].strip()))
	except ValueError:
		return make_response("Invalid IP!", 400)
	if IsUserBanned(ip):
		return redirect("/admin/bannedips")

	Log("admin", current_user.username + " performed ban on " + ip)
	
	newban = Bans(username=ip, bantype="ip", author=current_user.username, time=int(time.time()))
	db.session.add(newban)
	db.session.commit()
 
	DiscordWebhookMessage(current_user.username + " performed ban on IP: " + ip)
	return redirect("/admin/bannedips")
  

@login_required
@app.route("/admin/bannedplayers")
def AdminBannedPlayers():
	if not isAdmin(current_user):
		return abort(404)

	bans = Bans.query.filter_by(bantype="userid").all()
	bans = [ban.as_dict() for ban in bans]
	
	#get player name
	for ban in bans:
		player = db.session.get(Player, ban["username"]) #older bans can be for ids that never existed
		if player is not None:
			ban["multiplayer_name"] = player.multiplayer_name or GetNameFromSave(player.game)
		if ban["time"] is not None:
			ban["time"] = datetime.fromtimestamp(ban["time"], tz=timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
 
	return render_template('admin_bannedplayers.html', bans=bans)

@login_required
@app.route("/admin/bannedips")
def AdminBannedIPs():
	if not isAdmin(current_user):
		return abort(404)

	bans = Bans.query.filter_by(bantype="ip").all()
	bans = [ban.as_dict() for ban in bans]
 
	for ban in bans:
		ban["time"] = datetime.fromtimestamp(ban["time"], tz=timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
	return render_template('admin_bannedips.html', bans=bans)

@login_required
@app.route("/admin/maintenance")
def AdminMaintenance():
	if not isAdmin(current_user):
		return abort(404)

	return render_template('admin_maintenance.html', maintenance=os.path.exists(MAINTENANCE_FILE))

@login_required
@app.route("/admin/maintenance/<action>")
def AdminMaintenanceAction(action):
	if not isAdmin(current_user):
		return abort(404)

	if action == "enable":
		open(MAINTENANCE_FILE, "w").close()
	elif action == "disable" and os.path.exists(MAINTENANCE_FILE):
		os.remove(MAINTENANCE_FILE)
	Log("admin", current_user.username + " updated maintenance mode to " + ("on" if os.path.exists(MAINTENANCE_FILE) else "off"))
	return redirect("/admin/maintenance")

@app.route("/admin/logout")
def AdminLogout():
	logout_user()
	return redirect("/admin")

BACKUPS_KEPT = 42 #7 days of scheduled ones

def Backup():
	#get date and time
	now = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
	os.makedirs("backup/" + now, exist_ok=True)
 
	#copy database
	with closing(sqlite3.connect("instance/cardwarskingdom.db")) as source, closing(sqlite3.connect(f"backup/{now}/cardwarskingdom.db")) as copy:
		source.backup(copy)
 
	#copy persist folder
	shutil.copytree("data/persist", f"backup/{now}/persist")
 
	#zip
	shutil.make_archive("backup/" + now, 'zip', "backup/" + now)
 
	#delete folder
	shutil.rmtree("backup/" + now)
 
	#delete the oldest, only files with a name this function makes
	backups = sorted(f for f in os.listdir("backup") if re.fullmatch(r"\d{4}-\d\d-\d\d_\d\d-\d\d-\d\d\.zip", f))
	for old in backups[:-BACKUPS_KEPT]:
		os.remove("backup/" + old)
	
	Log("admin", "Backed up")
	
	return True

@login_required
@app.route("/admin/misc")
def AdminMisc():
	if not isAdmin(current_user):
		return abort(404)

	return render_template('admin_misc.html')

@login_required
@app.route("/admin/logs/delete/olderthan/<days>")
def AdminLogsDeleteOlderThan(days):
	if not isAdmin(current_user):
		return abort(404)

	days = int(days)

	#delete logs older than x days
	db.session.query(Logs).filter(Logs.date < (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d")).delete()
	db.session.commit()
 
	Log("admin", current_user.username + " deleted logs older than " + str(days) + " days")
 
	return redirect("/admin/logs")

@login_required
@app.route("/admin/upsight/delete/olderthan/<days>")
def AdminUpsightDeleteOlderThan(days):
	if not isAdmin(current_user):
		return abort(404)

	#convert days to seconds
	days = int(days)
	seconds = days * 86400

	#delete logs older than x days
	db.session.query(UpsightLogs).filter(UpsightLogs.time < int(time.time()) - seconds).delete()
	db.session.commit()
 
	Log("admin", current_user.username + " deleted upsight logs older than " + str(days) + " days")
 
	return redirect("/admin/upsight")

@login_required
@app.route("/admin/logs", methods=['GET'])
def AdminLogs():
	if not isAdmin(current_user):
		return abort(404)    

	perpage = 20
	pagerequest = request.args.get('page', 1, type=int)
	query = request.args.get('query', '', type=str)
	logs = db.paginate(db.select(Logs).order_by(Logs.id.desc()), page=pagerequest, per_page=perpage)
	
	if query != '':
		logs = db.paginate(db.select(Logs).filter(Logs.player == query).order_by(Logs.id.desc()), page=pagerequest, per_page=perpage)
		
	return render_template('admin_logs.html', logs=logs, query=query)

@login_required
@app.route("/admin/upsight", methods=['GET'])
def AdminUpsight():
	if not isAdmin(current_user):
		return abort(404)

	perpage = 20
	pagerequest = request.args.get('page', 1, type=int)
	query = request.args.get('query', '', type=str)
	logs = db.paginate(db.select(UpsightLogs).order_by(UpsightLogs.id.desc()), page=pagerequest, per_page=perpage)
	
	if query != '':
		logs = db.paginate(db.select(UpsightLogs).filter(UpsightLogs.player_id == query).order_by(UpsightLogs.id.desc()), page=pagerequest, per_page=perpage)
  
	#convert time
	for log in logs.items:
		log.time = datetime.fromtimestamp(log.time)
		
	return render_template('admin_upsight.html', logs=logs, query=query)

class Bans(db.Model):
	username = db.Column(db.String(80), primary_key=True)
	bantype = db.Column(db.String(80), nullable=False)
	author = db.Column(db.String(80), nullable=True)
	time = db.Column(db.Integer, nullable=True, default=int(time.time()))
	
	def as_dict(self):
		return {c.name: getattr(self, c.name) for c in self.__table__.columns}

class Logs(db.Model):
	id = db.Column(db.Integer, primary_key=True)
	date = db.Column(db.String(80), nullable=False)
	time = db.Column(db.String(80), nullable=False)
	player = db.Column(db.String(80), nullable=False)
	ip = db.Column(db.String(80), nullable=True)
	message = db.Column(db.String(8192), nullable=False)
 
class UpsightLogs(db.Model):
	id = db.Column(db.Integer, primary_key=True)
	player_id = db.Column(db.String(80), nullable=False)
	time = db.Column(db.Integer, nullable=False, default=int(time.time()))
	event = db.Column(db.String(80), nullable=False)
	action = db.Column(db.String(80), nullable=False)
	message = db.Column(db.String(1024), nullable=True)
 
def PlayerLog(ip:str,player:str, message:str):
	db_log = Logs(date=datetime.now().strftime("%Y-%m-%d"), time=datetime.now().strftime("%H:%M:%S"), player=player, ip=ip, message=message)
	db.session.add(db_log)
	db.session.commit()
 
def IPFromRequest(request:Request):
	return request.remote_addr

class Player(db.Model):
	username = db.Column(db.String(80), primary_key=True, unique=True, nullable=False)
	game = db.Column(db.String(8192), nullable=True)
	multiplayer_name = db.Column(db.String(128), nullable=True)
	icon = db.Column(db.String(128), nullable=True)
	deck = db.Column(db.String(1024), nullable=True)
	deck_rank = db.Column(db.String(16), nullable=True)
	landscapes = db.Column(db.String(1024), nullable=True)
	helper_creature = db.Column(db.String(1024), nullable=True)
	leader = db.Column(db.String(128), nullable=True)
	leader_level = db.Column(db.Integer, nullable=True)
	allyboxspace = db.Column(db.Integer, nullable=True)
	level = db.Column(db.Integer, nullable=True)
	friends = db.Column(db.String(8192), nullable=True, default="[]")
	friend_requests = db.Column(db.String(8192), nullable=True, default="[]")
	last_online = db.Column(db.Integer, nullable=True, default=int(time.time()))
	helpcount = db.Column(db.Integer, nullable=True, default=0)
	anonymoushelpcount = db.Column(db.Integer, nullable=True, default=0)
	devicename = db.Column(db.String(128), nullable=True)
 
	def as_dict(self):
		return {c.name: getattr(self, c.name) for c in self.__table__.columns}

class AuthToken(db.Model):
	token_hash = db.Column(db.String(64), primary_key=True)
	username = db.Column(db.String(80), nullable=False, index=True)

#One-time code for signing in to an existing account on another device
class TransferCode(db.Model):
	code_hash = db.Column(db.String(64), primary_key=True)
	username = db.Column(db.String(80), nullable=False, unique=True)
	expires = db.Column(db.Integer, nullable=False)

def RequestToken():
	header = request.headers.get("Authorization", "")
	return header[len("Bearer "):].strip() if header.startswith("Bearer ") else ""

def HashToken(token):
	return hashlib.sha256(token.encode('utf-8')).hexdigest()

def SentByPlayer(username):
	auth = db.session.get(AuthToken, HashToken(RequestToken()))
	return auth is not None and auth.username == username

def NewLeaderLevel(player, level):
	return int(level) if SentByPlayer(player.username) else max(int(level), player.leader_level or 0)

@app.before_request
def CheckPlayerToken():
	#browsers ask permission with a token-less OPTIONS first, which Flask answers without running the route
	if request.method == 'OPTIONS' or not request.path.startswith(("/analytics/", "/multiplayer/", "/persist/")):
		return
	claimed = {request.headers.get("Player-Id"), (request.view_args or {}).get("player_id")}
	if request.method == 'POST':
		claimed.update(parse_qs(request.get_data().decode('utf-8', 'replace')).get("player_id", []))
	claimed.discard(None)
	if not claimed:
		return
	auth = db.session.get(AuthToken, HashToken(RequestToken()))
	if auth is not None:
		claimed.discard(auth.username)
	if AuthToken.query.filter(AuthToken.username.in_(claimed)).first() is not None:
		abort(401)

#Lets the web build call the server from another domain. Cookies aren't allowed, so admin logins stay out of reach.
@app.after_request
def AllowWebBuild(response):
	if not request.path.startswith("/admin"):
		response.headers["Access-Control-Allow-Origin"] = "*"
		response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE"
		response.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type, If-Match, If-None-Match, Age, Version, Platform, Player-Id, X-Nick-Description, Event-Type, Event-Action, Match-Id"
		response.headers["Access-Control-Expose-Headers"] = "Date, ETag, Age"
		response.headers["Access-Control-Max-Age"] = "7200"
	return response

@app.route("/")
def Index():
	return "200 App server running"

@app.route("/persist/static/manifest.json")
def Manifest():
	with open("data/persist/manifest.json", "r") as f:
		return f.read()

#only works in v1.18.0
@app.route("/persist/static/blueprints", methods=['GET'])
def Blueprints():
	data = []
	for root, dirs, files in os.walk("data/persist/blueprints"):
		for file in files:
			data.append({
				"name": file.replace(".json", ""),
				"data": open(f"{root}/{file}", "r").read()
			})
	return jsonify(data)

@app.route("/persist/messages_received_ids")
def PersistMessagesReceivedIDs():
	return send_from_directory(directory="", path="data/persist/messages_received_ids.json", as_attachment=True, download_name="messages_received_ids.json")
	
@app.route("/persist/messages_get/<string:message>")
def PersistMessagesGet(message):
    #check if message exists
	if not os.path.exists(f"data/persist/messages/{message}.json"):
		return make_response("Message not found!", 404)
	return send_from_directory(directory="", path=f"data/persist/messages/{message}.json", as_attachment=True, download_name=f"{message}.json")

@app.route("/time/")
def Time():
	data = {
		"data": {
			"server_time": f"{datetime.now(timezone.utc).strftime('%a, %d %b %Y %H:%M:%S GMT')}",
		}
	}
	return jsonify(data)

@app.route("/account/preAuth/")
def AccountPreAuth():
	data = {
		"data": {
			"nonce": os.urandom(32).hex()
		}
	}
	return jsonify(data)

def NewPlayerId():
	while True:
		digits = "".join(secrets.choice(string.digits) for _ in range(6))
		player_id = f"{digits[:3]}-{digits[3:]}"
		if db.session.get(Player, player_id) is None:
			return player_id

@app.route("/account/guest/", methods=['POST'])
def AccountGuest():
	token = RequestToken()
	if len(token) < 32:
		return make_response("Missing token!", 400)

	ip = IPFromRequest(request)
	auth = db.session.get(AuthToken, HashToken(token))
	username = auth.username if auth else request.form.get("player_id", "")
	if IsUserBanned(username, ip):
		return make_response("User is banned!", 400)

	db_user = db.session.get(Player, username)
	isplayernew = db_user is None
	if isplayernew:
		if auth is None:
			username = NewPlayerId()
		db.session.add(Player(username=username))
	elif auth is None:
		#The id alone is public, so the device name saves are already checked against has to match too
		wrongdevice = db_user.devicename and unquote(db_user.devicename) != request.form.get("device_name")
		if wrongdevice or AuthToken.query.filter_by(username=username).first() is not None:
			PlayerLog(ip=ip, player=username, message="Refused to link player to a new token")
			return make_response("Account belongs to another device!", 403)

	if auth is None:
		db.session.add(AuthToken(token_hash=HashToken(token), username=username))
	db.session.commit()
	if auth is None:
		PlayerLog(ip=ip, player=username, message="Created new guest player" if isplayernew else "Linked existing player to a token")

	return jsonify({
		"data": {
			"user_id": username,
			"is_new": isplayernew
		}
	})

TRANSFER_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" #no 0/O or 1/I
TRANSFER_CODE_MINUTES = 15

#Old device: get a code to type into the new device
@app.route("/account/transfer_code/", methods=['POST'])
def AccountTransferCode():
	auth = db.session.get(AuthToken, HashToken(RequestToken()))
	if auth is None:
		abort(401)
	code = "".join(secrets.choice(TRANSFER_CODE_ALPHABET) for _ in range(8))
	TransferCode.query.filter_by(username=auth.username).delete()
	db.session.add(TransferCode(code_hash=HashToken(code), username=auth.username, expires=int(time.time()) + TRANSFER_CODE_MINUTES * 60))
	db.session.commit()
	return jsonify({"success": True, "code": f"{code[:4]}-{code[4:]}"})

#New device: point its token at the account the code belongs to. Each code works once.
@app.route("/account/redeem/", methods=['POST'])
def AccountRedeem():
	auth = db.session.get(AuthToken, HashToken(RequestToken()))
	if auth is None:
		abort(401)
	code = "".join(c for c in request.form.get("code", "").upper() if c in TRANSFER_CODE_ALPHABET)
	row = db.session.get(TransferCode, HashToken(code))
	username = row.username if row else None
	#the delete decides, so two devices sending the same code at once can't both use it
	if TransferCode.query.filter(TransferCode.code_hash == HashToken(code), TransferCode.expires > time.time()).delete() == 0:
		db.session.commit()
		PlayerLog(ip=IPFromRequest(request), player=auth.username, message="Entered a bad transfer code")
		return jsonify({"success": False})

	oldusername = auth.username
	auth.username = username
	db.session.flush()
	if AuthToken.query.filter_by(username=oldusername).first() is None:
		#Nobody holds this token: it keeps the account left behind from counting as a claimable pre-token one
		db.session.add(AuthToken(token_hash=HashToken(secrets.token_urlsafe(32)), username=oldusername))
	db.session.commit()
	PlayerLog(ip=IPFromRequest(request), player=username, message="Transferred to a new device, which left " + oldusername)
	return jsonify({"success": True})

@app.route("/persist/getcc/")
def GetCountryCode():
	data = {
		"ip": IPFromRequest(request),
		"country_code": "US"
	}
	return jsonify(data)

@app.route("/multiplayer/new_player/", methods=['POST'])
def MultiplayerNewPlayer():
	clientData = parse_qs(request.get_data().decode('utf-8'))
	clientData = {k: v[0] if len(v) == 1 else v for k, v in clientData.items()}
 
	#Make sure username is valid
	if InvalidUsername(clientData["name"]):
		return make_response("Invalid username!", 400)

	db_user = Player.query.filter_by(username=clientData["player_id"]).first()
	if db_user is None:
		return make_response("No player found!", 404)

	db_user.multiplayer_name = clientData["name"]
	db_user.icon = clientData["icon"]
	db_user.deck_rank = clientData["deck_rank"]
	db_user.landscapes = clientData["landscapes"]
	db_user.helper_creature = clientData["helper_creature"]
	db_user.leader = clientData["leader"]
	db_user.leader_level = NewLeaderLevel(db_user, clientData["leader_level"])
	db_user.allyboxspace = clientData["allyboxspace"]
	db_user.level = clientData["level"]
	db.session.commit()
 
	PlayerLog(IPFromRequest(request), clientData["player_id"], f"Set Multiplayer name to {clientData['name']}\nSet Deck Rank to {clientData['deck_rank']}\nSet Landscapes to {clientData['landscapes']}\nSet Helper Creature to {clientData['helper_creature']}\nSet Leader to {clientData['leader']}\nSet Leader Level to {clientData['leader_level']}\nSet Allyboxspace to {clientData['allyboxspace']}\nSet Level to {clientData['level']}")
 
	return jsonify({
		"success": True,
		"data": {
			"name": clientData["name"],
			"icon": clientData["icon"],
			"leader": clientData["leader"],
			"level": str(clientData["leader_level"]),
			"trophies": "0" #Unused
		}
	})	

@app.route("/multiplayer/update_deck_name/", methods=['POST'])
def MultiplayerUpdateDeckName():
	clientData = parse_qs(request.get_data().decode('utf-8'))
	clientData = {k: v[0] if len(v) == 1 else v for k, v in clientData.items()}

	if InvalidUsername(clientData["name"]):
		return make_response("Invalid username!", 400)

	db_user = Player.query.filter_by(username=clientData["player_id"]).first()
	if db_user is None:
		return make_response("No player found!", 404)

	db_user.deck_rank = clientData["deck_rank"]
	db_user.landscapes = clientData["landscapes"]
	db_user.helper_creature = clientData["helper_creature"]
	db_user.leader = clientData["leader"]
 
	#if this is a fresh account and user is attempting to set leader level to a high number, ban user
	if db_user.leader_level is None and int(clientData["leader_level"]) > 5:
		DiscordWebhookMessage(f"{clientData['player_id']} attempted to set leader level to a {clientData['leader_level']} on a fresh account! IP: " + IPFromRequest(request))
		if SentByPlayer(clientData["player_id"]):
			SystemBan(clientData["player_id"])
	elif db_user.leader_level is not None and int(clientData["leader_level"]) > int(db_user.leader_level) + 10: #Make sure leader level is incremented by more than 10, if not, ban user
		DiscordWebhookMessage(f"{clientData['player_id']} attempted to set leader level to {clientData['leader_level']} when it was set to {db_user.leader_level}! IP: " + IPFromRequest(request))
		if SentByPlayer(clientData["player_id"]):
			SystemBan(clientData["player_id"])
 
	db_user.leader_level = NewLeaderLevel(db_user, clientData["leader_level"])
	db_user.allyboxspace = clientData["allyboxspace"]
 
	db.session.commit()
 
	PlayerLog(IPFromRequest(request), clientData["player_id"], f"Set Deck Rank to {clientData['deck_rank']}\nSet Landscapes to {clientData['landscapes']}\nSet Helper Creature to {clientData['helper_creature']}\nSet Leader to {clientData['leader']}\nSet Leader Level to {clientData['leader_level']}\nSet Allyboxspace to {clientData['allyboxspace']}")
 
	return jsonify({
		"success": True
	})
 
def get_hash_string(source_value, key):
	hmac_sha256 = hmac.new(key.encode('utf-8'), source_value.encode('utf-8'), hashlib.sha256)
	return hmac_sha256.hexdigest()

@app.route("/persist/user_action2/", methods=['POST'])
def UserAction2():
	clientData = parse_qs(request.get_data().decode('utf-8'))
	clientData = {k: v[0] if len(v) == 1 else v for k, v in clientData.items()}
 
	if IsUserBanned(clientData["player_id"], IPFromRequest(request)):
		return make_response("User is banned!", 400)
	
	UpdateLastOnline(clientData["player_id"])
 
	#Check if an event was sent
	if "evt" in clientData:
		db_user = Player.query.filter_by(username=clientData["player_id"]).first()
		if db_user is None:
			return make_response("No player found!", 404)
		
		FreeHardCurrency = int(clientData["fr"])
		df = int(clientData["df"])
  
		finalamount = FreeHardCurrency + df

		PlayerLog(IPFromRequest(request), clientData["player_id"], f"User Action: {clientData['evt']}\nFree Hard Currency: {FreeHardCurrency}\nDF: {df}\nFinal Amount: {finalamount}")
  
		key = "5424498w34tiowhtgoae0tu4iksdf4_4" + clientData["player_id"] + "650"
		handle = get_hash_string(clientData["player_id"], key)

		data = {
			"success": True,
			"data": "{\"fields\": {\"level2\": " + str(finalamount) +  ", \"handle\": \"" + handle + "\"}}",
		}
	else:
		data = {
			"success": True,
		}
	
	return jsonify(data) 

def InvalidUsername(username):
	username = username.lower()
	for char in badcharaters:
		if char in username:
			return True
	if username == 'ua' or username == 'guest':
		return True
	return False

def IsUserBanned(username, ip=None):
	#check if user is in banlist
	db_user = Bans.query.filter_by(username=username).first()
	if db_user is not None:
		return True

	if ip is None:
		return False

	#check if ip is in banlist
	db_ip = Bans.query.filter_by(username=ip).first()
	if db_ip is not None:
		return True
	
	return False

@app.route("/persist/game", methods=['GET', 'PUT'])
def PersistGame():
 
	if request.headers.get("Player-Id") is None:
		DiscordWebhookMessage("User attempted to access game without Player-Id header. IP: " + IPFromRequest(request))
		abort(404)
	username = request.headers.get("Player-Id")
 
	#verify headers
	if request.headers.get("Age") is None:
		DiscordWebhookMessage(username +" attempted to access game without Age header. IP: " + IPFromRequest(request))
		abort(404)
	#browsers don't let the web build change its User-Agent
	if request.headers.get("User-Agent") != "Innertube Explorer v0.1" and request.headers.get("Platform") != "WebGLPlayer":
		DiscordWebhookMessage(username +" attempted to access game without User-Agent header. IP: " + IPFromRequest(request))
		abort(404)
	if request.headers.get("Platform") is None:
		DiscordWebhookMessage(username +" attempted to access game without Platform header. IP: " + IPFromRequest(request))
		abort(404)
	if request.headers.get("Version") is None:
		DiscordWebhookMessage(username +" attempted to access game without Version header. IP: " + IPFromRequest(request))
		abort(404)
	if request.method == 'PUT':
		if request.headers.get("X-Nick-Description") is None:
			DiscordWebhookMessage(username +" attempted to access game without X-Nick-Description header. IP: " + IPFromRequest(request))
			abort(404)
  
	if InvalidUsername(username):
		return make_response("Invalid Username!", 400)
	if IsUserBanned(username, IPFromRequest(request)):
		return make_response("No game found!", 404)

	#Device name check
	if request.method == 'PUT':
		DeviceNameUser = Player.query.filter_by(username=username).first()
		devicename = request.headers["X-Nick-Description"]

		#check if player's devicename is empty, if so, set it to X-Nick-Description
		#players with a token have already proven who they are, and can move to another device
		if DeviceNameUser.devicename is None or DeviceNameUser.devicename == b"" or AuthToken.query.filter_by(username=username).first() is not None:
			DeviceNameUser.devicename = devicename
			db.session.commit()

		#check if player's devicename is the same as X-Nick-Description, if not, return error
		if DeviceNameUser.devicename != devicename:
			DiscordWebhookMessage(username + " attempted to access game with wrong device name. Device name: '" + devicename + "'. IP: " + IPFromRequest(request))
			return make_response("Invalid Username!", 400)
	
	UpdateLastOnline(username)
 
	#check if user is PVP banned
	pvp_ban_db_user = Player.query.filter_by(username=username).first()
	if pvp_ban_db_user is not None:
		try:
			game = DecryptGameData(pvp_ban_db_user.game)
			if game is not None:
				if int(game["Zxcvbnm"]) == 1:
					DiscordWebhookMessage(username +" attempted to access game while PVP banned. IP: " + IPFromRequest(request))
					SystemBan(username)
					return make_response("User is banned!", 400)
		except Exception as e:
			Log("persist", "Error while checking if user is PVP banned: " + str(e))
	
	if request.method == 'GET':
		db_user = Player.query.filter_by(username=username).first()
		if db_user is None:
			return make_response("No game found!", 404)
		if db_user.game is None:
			return make_response("No game found!", 404)
		if db_user.game == b"" or db_user.game == b" ":
			return make_response("No game found!", 404)
		return db_user.game

	if request.method == 'PUT':
		data = request.data

		#check if data is encrypted
		if not data.startswith(b"username=") or data.startswith(b"{"):
			DiscordWebhookMessage(username +" attempted to put game data without encryption. IP: " + IPFromRequest(request) + ". Data: " + data.decode("utf-8")[:50])
		
		db_user = Player.query.filter_by(username=username).first()
		if db_user is None:
			return make_response("No game found!", 404)
		db_user.game = data
		db.session.commit()
		return make_response("OK", 200)


def LockDatabase():
	db.session.execute(text("BEGIN IMMEDIATE"))

def UpdateLastOnline(player_id):
	user = Player.query.filter_by(username=player_id).first()
	if user is None:
		return None
	user.last_online = int(time.time())
	db.session.commit()

def AllyBoxSpaceNotExceeded(player_id):
	user = Player.query.filter_by(username=player_id).first()
	if user is None:
		return None

	#count number of friends
	friends = json.loads(user.friends)
 
	friends_count = 0
 
	for friend in friends:
		#check if user is banned
		if IsUserBanned(friend):
			continue
		friend_user = Player.query.filter_by(username=friend).first()
		if friend_user is None:
			continue

		friends_count += 1
	
	return friends_count < user.allyboxspace

@app.route("/persist/friends/<string:player_id>")
def PersistFriends(player_id):
	UpdateLastOnline(player_id)
	db_user = Player.query.filter_by(username=player_id).first()
 
	if db_user is None:
		return make_response("No player found!", 404)

	data = []
 
	player_friends = json.loads(db_user.friends)
 
	for friend in player_friends:
		#check if user is banned
		if IsUserBanned(friend):
			continue
		friend_user = Player.query.filter_by(username=friend).first()
		allyinfo = GetAllyInfo(friend, True)
		if allyinfo is not None:
			data.append(allyinfo)
 
	return jsonify(data)

@app.route("/persist/friends_find_candidatesDW/", methods=['POST'])
def PersistFriendsFindCandidates():
	clientData = parse_qs(request.get_data().decode('utf-8'))
	clientData = {k: v[0] if len(v) == 1 else v for k, v in clientData.items()}
 
	db_user = Player.query.filter_by(username=clientData["player_id"]).first()
 
	if db_user is None:
		return make_response("No player found!", 404)

	data = []
 
	player_friends = json.loads(db_user.friends)
 
	for friend in player_friends:
		#check if user is banned
		if IsUserBanned(friend):
			continue
		friend_user = Player.query.filter_by(username=friend).first()
		#add ally if the level is withen clientData["level"]
		allyinfo = GetAllyInfo(friend, True)
		if allyinfo is not None:
			data.append(allyinfo)
		
	#Add explorers
	strangers = Player.query.filter(
		Player.username != clientData["player_id"],  # not the player
		Player.username.notin_(player_friends),  # not a friend
		Player.helper_creature != None,  # has a helper creature
		Player.leader_level.between(db_user.leader_level - int(clientData["level"]), db_user.leader_level + int(clientData["level"]))  # level is within clientData["level"]
	).order_by(func.random()).limit(3).all()
 
	for stranger in strangers:
		if IsUserBanned(stranger.username):
			continue

		allyinfo = GetAllyInfo(stranger.username, False)
		if allyinfo is not None:
			data.append(allyinfo)
	
	#randomize list
	data = random.sample(data, len(data))
  
	data2 = {
		"success": True,
		"data": json.dumps(data)
	}
	return jsonify(data2)

@app.route("/persist/friends_use_friendDW/", methods=['POST'])
def PersistFriendsUseFriend():
	clientData = parse_qs(request.get_data().decode('utf-8'))
	clientData = {k: v[0] if len(v) == 1 else v for k, v in clientData.items()}
 
 
	db_ally = Player.query.filter_by(username=clientData["friendid"]).first()

	if db_ally is None:
		return make_response("No player found!", 500)

	db_ally.helpcount = int(db_ally.helpcount) + 1
	db.session.commit()
 
	data = {
		"success": True,
	}
	return jsonify(data)

@app.route("/persist/friends_use_playerDW/", methods=['POST'])
def PersistFriendsUsePlayer():
	clientData = parse_qs(request.get_data().decode('utf-8'))
	clientData = {k: v[0] if len(v) == 1 else v for k, v in clientData.items()}
 
 
	db_stranger = Player.query.filter_by(username=clientData["userid"]).first()
	if db_stranger is None:
		return make_response("No player found!", 404)

	db_stranger.anonymoushelpcount = int(db_stranger.anonymoushelpcount) + 1
	db.session.commit()
 
	data = {
		"success": True,
	}
	return jsonify(data)

@app.route("/persist/friends_request_withmyinfoDW/", methods=['POST'])
def PersistFriendsRequestWithMyInfo():
	clientData = parse_qs(request.get_data().decode('utf-8'))
	clientData = {k: v[0] if len(v) == 1 else v for k, v in clientData.items()}
 
	UpdateLastOnline(clientData["player_id"])
	LockDatabase()
	
	try:
		invite_user = Player.query.filter_by(username=clientData["invite_id"].replace("_", "-")).first()
	except:
		return make_response("No player found!", 400)
	if invite_user is None:
		return make_response("No player found!", 400)

	db_user = Player.query.filter_by(username=clientData["player_id"]).first()
	if db_user is None:
		return make_response("No player found!", 400)


	inviteuserfr = json.loads(invite_user.friend_requests)

	#Player ally check
	allycheck = AllyBoxSpaceNotExceeded(clientData["player_id"])
	if allycheck == False:
		return jsonify({
			"success": True,
			"info": "exceed me"
		})
  
	#friend ally check
	friendallycheck = AllyBoxSpaceNotExceeded(clientData["invite_id"].replace("_", "-"))
	if friendallycheck == False:
		return jsonify({
			"success": True,
			"info": "exceed"
		})
 
	#check if player already sent a request
	if clientData["player_id"] not in inviteuserfr:
		inviteuserfr.append(clientData["player_id"])
		invite_user.friend_requests = json.dumps(inviteuserfr)
		db.session.commit()
		return jsonify({
			"success": True
		})
	else:
		return jsonify({
			"success": True,
			"info": "duplicate"
		})
  
def GetAllyInfo(player_id: str, isally: bool):
	db_user = Player.query.filter_by(username=player_id).first()
	if db_user is None:
		return None
	if db_user.multiplayer_name is None:
		return None
	data = {
		"fields": {
			"user_id": db_user.username,
			"name": db_user.multiplayer_name,
			"icon": db_user.icon,
			"rankxp": db_user.leader_level,
			"helpcount": db_user.helpcount if db_user.helpcount is not None else "0",
			"anonymoushelpcount": db_user.anonymoushelpcount if db_user.anonymoushelpcount is not None else "0",
			"helpercreatureid": db_user.leader,
			"helpercreature": db_user.helper_creature,
			"landscapes": db_user.landscapes,
			"ally": "1" if isally else "0",
			"sincelastactivedate": str(int(time.time()) - db_user.last_online)	
		}
	}
	return data

@app.route("/persist/friends_all_requests_received/<string:player_id>", methods=['GET'])
def PersistFriendsAllRequestsReceived(player_id):
	db_user = Player.query.filter_by(username=player_id).first()
	if db_user is None:
		return make_response("No player found!", 400)

	data = []
 
	playerfriendrequests = json.loads(db_user.friend_requests)
 
	for friendrequest in playerfriendrequests:
		allyinfo = GetAllyInfo(friendrequest, False)
		if allyinfo is not None:
			data.append(allyinfo)
 
	return jsonify(data)

@app.route("/persist/friends_deny_request/<string:player_id>/<string:invite_id>", methods=['GET'])
def PersistFriendsDenyRequest(player_id, invite_id):
	db_user = Player.query.filter_by(username=player_id).first()
	if db_user is None:
		return make_response("No player found!", 400)

	UpdateLastOnline(player_id)	
	LockDatabase()
 
	#remove friend request
	player_requests = json.loads(db_user.friend_requests)
	player_requests.remove(invite_id)
	db_user.friend_requests = json.dumps(player_requests)
 
	db.session.commit()
	return jsonify({
		"success": True
	})
 
@app.route("/persist/friends_confirm_request_withmyinfoDW/", methods=['POST'])
def PersistFriendsConfirmRequestWithMyInfo():
	clientData = parse_qs(request.get_data().decode('utf-8'))
	clientData = {k: v[0] if len(v) == 1 else v for k, v in clientData.items()}
 
	UpdateLastOnline(clientData["player_id"])
	LockDatabase()
 
	db_user = Player.query.filter_by(username=clientData["player_id"]).first()
	if db_user is None:
		return make_response("No player found!", 400)

	#Player ally check
	allycheck = AllyBoxSpaceNotExceeded(clientData["player_id"])
	if allycheck == False:
		return jsonify({
			"success": True,
			"info": "exceed me"
		})
  
	#friend ally check
	friendallycheck = AllyBoxSpaceNotExceeded(clientData["invite_id"])
	if friendallycheck == False:
		return jsonify({
			"success": True,
			"info": "exceed"
		})

	#remove friend request
	player_requests = json.loads(db_user.friend_requests)
	player_requests.remove(clientData["invite_id"])
	db_user.friend_requests = json.dumps(player_requests)
 
	#add friend
	player_friends = json.loads(db_user.friends)
	player_friends.append(clientData["invite_id"])
	db_user.friends = json.dumps(player_friends)
 
	#add self to friend's friend list
	friend_user = Player.query.filter_by(username=clientData["invite_id"]).first()
 
	if friend_user is None:
		return make_response("No player found!", 400)

	friend_friends = json.loads(friend_user.friends)
	friend_friends.append(clientData["player_id"])
	friend_user.friends = json.dumps(friend_friends)
 
	db.session.commit()
 
	return jsonify({
		"success": True
	})
 
@app.route("/persist/friends_remove/<string:player_id>/<string:invite_id>", methods=['GET'])
def PersistFriendsRemove(player_id, invite_id):
	LockDatabase()
	db_user = Player.query.filter_by(username=player_id).first()
	if db_user is None:
		return make_response("No player found!", 400)

	#remove friend
	player_friends = json.loads(db_user.friends)
	player_friends.remove(invite_id)
	db_user.friends = json.dumps(player_friends)
 
	#remove self from friend
	friend_user = Player.query.filter_by(username=invite_id).first()
 
	if friend_user is None:
		return make_response("No player found!", 400)

	friend_friends = json.loads(friend_user.friends)
	friend_friends.remove(player_id)
	friend_user.friends = json.dumps(friend_friends)
	
	db.session.commit()
 
	return jsonify({
		"success": True
	})

@app.route("/analytics/upsight", methods=['POST'])
def AnalyticsUpsight():
	headers = request.headers

	if headers.get("Player-Id") is None or headers.get("Event-Type") is None or headers.get("Event-Action") is None:
		return make_response("Bad request!", 400)

	message = request.get_data().decode('utf-8')
	if message == "null":
		message = None

	newAnalytics = UpsightLogs(
		player_id=headers.get("Player-Id"),
		time=int(time.time()),
		event=headers.get("Event-Type"),
		action=headers.get("Event-Action"),
		message=message
	)
	db.session.add(newAnalytics)
	db.session.commit()
 
	if headers.get("Event-Action") == "detector" and SentByPlayer(headers.get("Player-Id")):
		DiscordWebhookMessage(f"{headers.get('Player-Id')} triggered ACTk Anti-Cheat. Data: {message}")
		SystemBan(headers.get("Player-Id"))
 
	return make_response("OK", 200)

@app.route("/analytics/pvpmatch", methods=['POST'])
def AnalyticsPVPMatch():
	headers = request.headers

	#both end up in the file name below
	if headers.get("Player-Id") is None or InvalidUsername(headers.get("Player-Id")) or InvalidUsername(headers.get("Match-Id", "unknown")):
		return make_response("Bad request!", 400)

	message = request.get_data().decode('utf-8')
	if message == "null":
		message = None
 
	#write to file
	os.makedirs("data/persist/pvpmatches", exist_ok=True)

	if len(message) > 20 * 1024 * 1024:
		return make_response("Data too large!", 400)
 
	with open("data/persist/pvpmatches/" + headers.get("Player-Id", "unknown") +"_"+ headers.get("Match-Id", "unknown") + ".json", "w") as outfile:
		message = json.loads(message)
		json.dump(message, outfile, indent=4)
 
	return make_response("OK", 200)

LEADERBOARD_SECONDS = 5 * 60
leaderboard_cache = (0, None) #when it was made, entries.

@app.route("/dw_leaderboard/fetchentries/", methods=['POST'])
def LeaderboardFetchEntries():
	global leaderboard_cache
	made, leaderboard = leaderboard_cache
	if leaderboard is None or time.time() - made > LEADERBOARD_SECONDS:
		leaderboard = MakeLeaderboard()
		leaderboard_cache = (time.time(), leaderboard)

	return jsonify({
		"success": True,
		"data" : f"{json.dumps(leaderboard)}"
	})

def MakeLeaderboard():
	#go through each players save and sort by ammount of wins
	allplayers = Player.query.all()
 
	leaderboard = []
 
	for player in allplayers:
		if player.multiplayer_name is None or player.multiplayer_name == b"" or player.multiplayer_name == b" ":
			continue
		if player.leader_level < 10:
			continue
		#check if player has been on in the past 31 days
		if time.time() - player.last_online > 60 * 60 * 24 * 31:
			continue

		playerwins = 0
		try:
			playerwins = GetPlayerWins(player.username)
		except Exception:
			continue
  
		if playerwins is None or playerwins == 0:
			continue
		leaderboard.append({
			"playerid": player.username,
			"playername": player.multiplayer_name,
			"score": int(playerwins)
		})
 
	#sort leaderboard by score
	leaderboard = sorted(leaderboard, key=lambda k: k['score'], reverse=True)
 
	leaderboard = leaderboard[:50]
	
	#set "ranking" based on position in leaderboard
	for i in range(len(leaderboard)):
		leaderboard[i]["ranking"] = int(i+1)
 
	return leaderboard
 
def GetPlayerWins(player_id):
	db_user = Player.query.filter_by(username=player_id).first()
	if db_user is None:
		return None

	if db_user.game is None or db_user.game == b"" or db_user.game == b" ":
		return None

	#check if player is game banned
	if IsUserBanned(player_id):
		return None

	#decrypt game
	try:
		game = DecryptGameData(db_user.game)
	except Exception:
		return None

	#check if user is PVP banned
	if game["Zxcvbnm"]:
		return None

	#which season is it?
	currentSeason = ""
	with open('data/persist/blueprints/db_PVPSeasons.json') as f:
		seasons = json.load(f)
		seasons = list(filter(lambda x: "EndDate" in x, seasons))
		#find the current season
		for season in seasons:
			#convert enddate to unix time
			if int(time.time()) < datetime.strptime(season["EndDate"], "%m/%d/%Y").timestamp():
				currentSeason = season["Season"]
				break
		#if the time is after enddate, use the last season
		if currentSeason == "":
			currentSeason = seasons[-1]["Season"]
   
	if game["ActivePvpSeason"] != currentSeason:
		return None

	if int(game["PvpPlayed"]) == 0:
		return None

	#count up wins
	#for each youWon: true in each battle history, add 1
	wins = 0
	for battle in game["BattleHistory"]:
		if battle["youWon"] == True and battle["season"] == currentSeason:
			wins += 1
	return wins

BACKUP_INTERVAL = 4 * 60 * 60

class ScheduledBackup(db.Model):
	period = db.Column(db.Integer, primary_key=True)

#Every worker tries this, the primary key lets one of them through per 4 hours
def BackupIfDue():
	try:
		with app.app_context():
			period = int(time.time()) // BACKUP_INTERVAL
			if db.session.get(ScheduledBackup, period) is not None:
				return
			db.session.add(ScheduledBackup(period=period))
			try:
				db.session.commit()
			except IntegrityError:
				return
			Backup()
	except Exception as e:
		Log("server", "Scheduled backup failed: " + str(e))

def run_scheduler():
    schedule.every(1).minutes.do(BackupIfDue)
    
    while True:
        schedule.run_pending()
        time.sleep(1)
	
def Log(category, message):
	os.makedirs("data/persist/logs", exist_ok=True)
	date = datetime.now().strftime("%Y-%m-%d")
	time = datetime.now().strftime("%H:%M:%S")
	with open("data/persist/logs/" + date + ".txt", "a") as f:
		log = f"{time} - [{category.upper()}] - {message} \n"
		f.write(log)

Log("server", "Starting server...")

with app.app_context(), db.engine.begin() as connection:
	connection.exec_driver_sql("BEGIN IMMEDIATE")

	#create version.txt if it doesn't exist
	version_file = "data/persist/version.txt"
	if not os.path.exists(version_file):
		with open(version_file, "w") as f:
			f.write("1.0.0")

	#check if flaskkey exists
	if not os.path.exists("flaskkey"):
		print("Creating new Flask secret key")
		#create a new key
		with open("flaskkey", "w") as f:
			f.write(''.join(random.choice(string.ascii_letters + string.digits) for i in range(50)))
	with open("flaskkey", "r") as f:
		app.secret_key = f.read()

	db.metadata.create_all(connection)

scheduler_thread = threading.Thread(target=run_scheduler, daemon=True)
scheduler_thread.start()

if __name__ == '__main__':
	app.run(debug=args.debug, port=args.port)
