import configparser
import sys
import json
from loguru import logger
from time import sleep
# https://support.kaspersky.com/help/KSC/15.3/KSCAPI/common/KlAkOAPI-15.3.tar.gz
# actual link can be found at https://support.kaspersky.com/ksc/15.1/211453?page=help
from KlAkOAPI.AdmServer import KlAkAdmServer
from KlAkOAPI.Params import KlAkParams
from KlAkOAPI.EventProcessingFactory import KlAkEventProcessingFactory
from KlAkOAPI.EventProcessing import KlAkEventProcessing
import urllib3
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
import pickle
from telethon.sync import TelegramClient

workdir = "/data/"
incidents = list()
is_telegram_connected = False
client = False


def send_telegram_message(message):
    global is_telegram_connected
    global api_id
    global api_hash
    global client
    global bot_token
    global telegram_usernames
    if DEBUGVERSION:
        print(message)
        return
    if not is_telegram_connected:
        client = TelegramClient('kavmon', api_id, api_hash)
        client.start(bot_token=bot_token)
        is_telegram_connected = True
    for username in telegram_usernames:
        try:
            client.send_message(username, message)
        except Exception as e:
            logger.exception(f"send_telegram_message failed: {e}")
            is_telegram_connected = False


def load_incidents(filename):
    if DEBUGVERSION:
        return list()
    try:
        with open(filename, 'rb') as f:
            return pickle.load(f)
    except FileNotFoundError:
        return list()
    except EOFError:
        return list()


def save_incidents(membership, filename):
    with open(filename, 'wb') as f:
        pickle.dump(membership, f)
    if DEBUGVERSION:  print(membership)


logger.remove()
logger.add(sys.stdout, level="INFO")
config = configparser.ConfigParser()
config.read(workdir + 'kav.ini')
kav_server_url = config.get('kav', 'kav_server_url')
kav_username = config.get('kav', 'kav_username')
kav_password = config.get('kav', 'kav_password')
polltime = config.getint('kav', 'polltime', fallback=10)
DEBUGVERSION = config.getboolean('kav', 'debug', fallback=True)
workdir = config.get('kav', 'workdir', fallback="")
if not DEBUGVERSION:
    logger.add(workdir + "events.log", rotation="10 MB", level="INFO")
pickle_filename = workdir + "kavalerts.pkl"
api_id = config.getint('Telegram', 'api_id')
api_hash = config.get('Telegram', 'api_hash')
bot_token = config.get('Telegram', 'bot_token')
telegram_usernames = config.get('Telegram', 'username').split(',')
VERIFY_SSL = False
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
PAGE_SIZE = 1000
server = KlAkAdmServer.Create(kav_server_url, kav_username, kav_password, verify=VERIFY_SSL, vserver="")
print(f"Connected to Kaspersky Security Center {datetime.now()}")
offset = 0
lifetimeSec = 60
# List of event attributes https://support.kaspersky.com/help/KSC/15.1/KSCAPI/a00133.html
vecFieldsToReturn = ["GNRL_EA_SEVERITY", "event_db_id", "rise_time", "event_type",
                     "event_type_display_name", "group_id", "group_name", "GNRL_EA_DESCRIPTION", "host_id", "hostdn"]
vecFieldsToOrder = []
incidents = load_incidents(pickle_filename)
last_hostid = 0
last_count = 0
last_hostn = ""

while True:
    options_format = KlAkParams()
    options_format.AddInt("GNRL_EA_SEVERITY", 4)
    options_format.AddBool('EVP_INCL_GNRL_EVENTS', True)
    options_format.AddString('KLEVP_EVENT_TYPE', "GNRL_EV_VIRUS_FOUND")
    timestmp = (datetime.utcnow() - timedelta(minutes=24 * 60))
    options_format.AddDateTime("KLEVP_EVENT_RISE_TIME_LEAST", timestmp)
    epfobj = KlAkEventProcessingFactory(server)
    res = epfobj.CreateEventProcessing2(options_format, vecFieldsToReturn, vecFieldsToOrder, lifetimeSec)
    iterstr = res.outpars["strIteratorId"]
    epobj = KlAkEventProcessing(server)
    res = epobj.GetRecordRange(iterstr, 0, 1000)
    events = res.outpars['pParamsEvents']['KLEVP_EVENT_RANGE_ARRAY']
    for event in events:
        incid = int(event['event_db_id'])
        hostid = int(event["host_id"])
        if not (incid in incidents):
            if last_hostid != hostid:
                if last_count > 0:
                    send_telegram_message(f"{last_count} more incidents with host {last_hostn} suppressed")
                    last_hostn = ""
                    last_count = 0
                send_telegram_message(
                    f" time UTC: {event['rise_time']} in group {event['group_name']} host {event['hostdn']} \n {event['GNRL_EA_DESCRIPTION']}")
            else:
                last_count = last_count + 1
                last_hostn = event['hostdn']
            last_hostid = hostid
            incidents.append(incid)
            save_incidents(incidents, pickle_filename)
            logger.info(event['GNRL_EA_DESCRIPTION'])
            for field in vecFieldsToReturn:
                logger.info(field)
                logger.info(event[field])
    if last_count > 0:
        send_telegram_message(f"{last_count} more incidents with host {last_hostn} suppressed")
        last_count = 0
        last_hostn = ""

    if DEBUGVERSION:
        exit(0)
    sleep(60 * polltime)
