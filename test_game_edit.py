"""Run with: python test_game_edit.py. Uses a throwaway copy of app.py so the real database is never touched."""
import base64
import gzip
import html
import json
import os
import re
import shutil
import sys
import tempfile
import traceback
from unittest import mock

here = os.path.dirname(os.path.abspath(__file__))
folder = tempfile.mkdtemp()
shutil.copy(os.path.join(here, "app.py"), folder)
shutil.copytree(os.path.join(here, "templates"), os.path.join(folder, "templates"))
os.chdir(folder)
sys.path.insert(0, folder)
import app as server

client = server.app.test_client()
PAGE = "/admin/players/123-456"
SAVE = {"PlayerName": "123-456", "MultiplayerPlayerName": "Zoë's </textarea> \"x\"", "SoftCurrency": 33, "PaidHardCurrency": 0, "FreeHardCurrency": 500,
	"PvpCurrency": 0, "InstalledDate": 1, "Zxcvbnm": 0, "MultiplayerLevel": 1, "InventorySpace": 25, "BattleHistory": [], "Inventory": [], "Nothing": None, "Ratio": 1.0, "Flag": True}

def stored():
	with server.app.app_context():
		return server.db.session.get(server.Player, "123-456").game

def run():
	with server.app.app_context():
		game = b"username=123-456&data=" + base64.b64encode(gzip.compress(json.dumps(SAVE).encode()))
		server.db.session.add(server.Player(username="123-456", game=game, last_online=1))
		server.db.session.commit()

	assert client.post(PAGE + "/game/edit", data={"player_game": "{}"}).status_code == 404 #not an admin
	assert stored() == game

	with mock.patch.object(server, "isAdmin", return_value=True), mock.patch.object(server, "current_user", mock.Mock(username="admin")):
		#what the page shows can be changed and saved, and nothing else in the save moves
		text = html.unescape(re.search("<textarea[^>]*>(.*)</textarea>", client.get(PAGE + "/game").text, re.S).group(1))
		assert json.loads(text) == SAVE
		edited = text.replace('"SoftCurrency": 33', '"SoftCurrency": 44')
		assert client.post(PAGE + "/game/edit", data={"player_game": edited}).status_code == 302
		prefix, data = stored().split(b"&data=")
		assert prefix == b"username=123-456"
		assert json.loads(gzip.decompress(base64.b64decode(data))) == {**SAVE, "SoftCurrency": 44}
		page = client.get(PAGE).text
		assert "<td>44</td>" in page and "<td>500</td>" in page

		#a typo never replaces a working save
		before = stored()
		for bad in ("{'a': 1}", "", "[]", "null"):
			assert client.post(PAGE + "/game/edit", data={"player_game": bad}).status_code == 400
		assert stored() == before

try:
	run()
	print("ok")
	code = 0
except Exception:
	traceback.print_exc()
	code = 1
sys.stdout.flush()
os._exit(code) #app.py's scheduler thread never ends
