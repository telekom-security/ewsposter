# honeypots/cowrie.py

import copy
import json
import os
import time
import re
from modules.ealert import EAlert
from datetime import datetime, timezone

# A session is sent when cowrie has logged its end. One that never ends in the
# log (cowrie was stopped) is sent once nothing has been logged for it for this
# many seconds; cowrie itself closes an idle session after 180 at the most.
OPEN_SESSION_WAIT = 600


def sessionSilent(session, now=None):
    """ seconds since the last log entry of a session, None if that cannot be told """
    try:
        last = datetime.fromisoformat(session['timestamp_last'])
    except (KeyError, TypeError, ValueError):
        return(None)

    if last.tzinfo is None:
        last = last.replace(tzinfo=timezone.utc)

    return(((now or datetime.now(timezone.utc)) - last).total_seconds())


def sessionOpen(session, now=None):
    """ True while a session should wait: not closed yet, and cowrie still logged something for it not long ago """
    if 'timestamp_close' in session:
        return(False)

    silent = sessionSilent(session, now)
    return(silent is not None and silent < OPEN_SESSION_WAIT)


def openSessions(ECFG, action, sessions=None):
    """
    cowrie.open holds the sessions that were not sent in the last round and
    whose start is no longer in the log: the log was rotated while they were
    open. Without it they could never be sent, the entry with their addresses
    and ports is gone.
    """
    filename = os.path.realpath(ECFG['homedir'] + os.sep + 'cowrie.open')  # a link (to a volume) stays a link

    if action == 'read':
        try:
            with open(filename, 'r') as reader:
                content = json.load(reader)
            return(content if isinstance(content, dict) else {})
        except (OSError, ValueError):
            return({})

    if action == 'write':
        with open(filename + '.tmp', 'w') as writer:
            json.dump(sessions, writer)
        os.replace(filename + '.tmp', filename)

    return()


def cowrie(ECFG):
    cowrie = EAlert('cowrie', ECFG)

    ITEMS = ['cowrie', 'nodeid', 'logfile']
    HONEYPOT = (cowrie.readCFG(ITEMS, ECFG['cfgfile']))

    if HONEYPOT.get('cowrie').lower() == "false":
        print(f"    -> Honeypot Cowrie set to false. Skip Honeypot.")
        return()

    cowrieSessionIDs = set(cowrie.fileIndex('cowrie.session', 'read'))
    cowrieSessions = {}
    cowrieCarried = openSessions(ECFG, 'read')
    cowrieStarted = set()

    cowrie.alertCount('COWRIE', 'reset_counter')

    while True:
        line = cowrie.lineREAD(HONEYPOT['logfile'], 'json')

        if isinstance(line, int):
            break
        if len(line) == 0:
            break
        if line == 'jsonfail':
            continue
        if not line['session'] or line['session'] in cowrieSessionIDs:
            continue

        sid = line['session']

        if line['eventid'] != 'cowrie.session.connect' and sid not in cowrieSessions and sid in cowrieCarried:
            """ began in a log that has been rotated away since: go on from what was known of it then """
            cowrieSessions[sid] = copy.deepcopy(cowrieCarried[sid])

        if sid in cowrieSessions and line.get('timestamp'):
            cowrieSessions[sid]['timestamp_last'] = line.get('timestamp')

        if line['eventid'] == 'cowrie.session.connect' and line['session'] not in cowrieSessions:
            cowrieStarted.add(sid)
            cowrieSessions[sid] = {}
            cowrieSessions[sid]['timestamp_last'] = line.get('timestamp')
            cowrieSessions[sid]['timestamp_start'] = line.get('timestamp')
            cowrieSessions[sid]['source_ip'] = line.get('src_ip')
            cowrieSessions[sid]['source_port'] = line.get('src_port')
            cowrieSessions[sid]['target_ip'] = line.get('dst_ip')
            cowrieSessions[sid]['target_port'] = line.get('dst_port')
            cowrieSessions[sid]['session_id'] = line.get('session')
            cowrieSessions[sid]['protocol'] = line.get('protocol')

        if line['eventid'] == 'cowrie.login.success' and line['session'] in cowrieSessions:
            cowrieSessions[sid]['login'] = "Success"
            cowrieSessions[sid]['username'] = line.get('username')
            cowrieSessions[sid]['password'] = line.get('password')
            cowrieSessions[sid]['timestamp_login'] = line.get('timestamp')

        if line['eventid'] == 'cowrie.login.failed' and line['session'] in cowrieSessions:
            cowrieSessions[sid]['login'] = "Fail"
            cowrieSessions[sid]['username'] = line.get('username')
            cowrieSessions[sid]['password'] = line.get('password')
            cowrieSessions[sid]['timestamp_login'] = line.get('timestamp')

        if line['eventid'] == 'cowrie.session.closed' and line['session'] in cowrieSessions:
            cowrieSessions[sid]['timestamp_close'] = line.get('timestamp')

        if line['eventid'] == 'cowrie.command.input' and line['session'] in cowrieSessions:
            try:
                cowrieSessions[sid]['input'].append(line['input'])
            except:
                cowrieSessions[sid]['input'] = [line.get('input')]

        if line['eventid'] == 'cowrie.client.version' and line['session'] in cowrieSessions:
            if "b'" in line["version"]:
                cowrieSessions[sid]['version'] = re.search(r"b'(.*)'", line.get("version"), re.M).group(1)
            else:
                cowrieSessions[sid]['version'] = line.get("version")

    """ sessions of a rotated log that this log says nothing more about """
    for sid in cowrieCarried:
        if sid not in cowrieSessions and sid not in cowrieSessionIDs:
            cowrieSessions[sid] = copy.deepcopy(cowrieCarried[sid])

    """ second loop """

    cowrieSent = set()
    cowrieNow = datetime.now(timezone.utc)

    for session in cowrieSessions:
        if sessionOpen(cowrieSessions[session], cowrieNow):
            """ still going on: an alert now would miss everything that follows, and a session is sent only once """
            continue

        cowrie.data('analyzer_id', HONEYPOT['nodeid']) if 'nodeid' in HONEYPOT else None

        if cowrieSessions[session]['timestamp_start']:
            cowrie.data('timestamp', datetime.fromisoformat(cowrieSessions[session]['timestamp_start']).strftime('%Y-%m-%d %H:%M:%S'))
            cowrie.data("timezone", time.strftime('%z'))

        cowrie.data('source_address', cowrieSessions[session]['source_ip']) if cowrieSessions[session]['source_ip'] else None
        cowrie.data('target_address', cowrieSessions[session]['target_ip']) if cowrieSessions[session]['target_ip'] else None
        cowrie.data('source_port', cowrieSessions[session]['source_port']) if cowrieSessions[session]['source_port'] else None
        cowrie.data('target_port', cowrieSessions[session]['target_port']) if cowrieSessions[session]['target_port'] else None
        cowrie.data('source_protocol', 'tcp')
        cowrie.data('target_protocol', 'tcp')

        if cowrieSessions[session]['target_port'] == "23" or cowrieSessions[session]['target_port'] == "2323":
            cowrie.request("description", "Telnet Honeypot Cowrie")
        else:
            cowrie.request("description", "SSH Honeypot Cowrie")

        cowrie.adata('sessionid', session) if session else None
        cowrie.adata('logintime', f"{cowrieSessions[session]['timestamp_login'][0:10]} {cowrieSessions[session]['timestamp_login'][11:19]}") if 'timestamp_login' in cowrieSessions[session] else None
        cowrie.adata('endtimetime', f"{cowrieSessions[session]['timestamp_close'][0:10]} {cowrieSessions[session]['timestamp_close'][11:19]}") if 'timestamp_close' in cowrieSessions[session] else None
        cowrie.adata('version', str(cowrieSessions[session]['version'])) if 'version' in cowrieSessions[session] else None
        cowrie.adata('login', cowrieSessions[session]['login']) if 'login' in cowrieSessions[session] else None
        cowrie.adata('username', cowrieSessions[session]['username']) if 'username' in cowrieSessions[session]else None
        cowrie.adata('password', cowrieSessions[session]['password']) if 'password' in cowrieSessions[session] else None
        cowrie.adata('input', cowrieSessions[session]['input']) if 'input' in cowrieSessions[session] else None
        cowrie.adata('hostname', ECFG['hostname'])
        cowrie.adata('externalIP', ECFG['ip_ext'])
        cowrie.adata('internalIP', ECFG['ip_int'])
        cowrie.adata('uuid', ECFG['uuid'])

        cowrie.fileIndex('cowrie.session', 'write', session)
        cowrieSent.add(session)

        if cowrie.buildAlert() == "sendlimit":
            break

    cowrie.finAlert()

    """ keep what the next round cannot read again: unsent sessions whose start is not in this log """
    cowrieKeep = {}
    for sid in cowrieSessions:
        if sid in cowrieSent:
            continue
        if sid not in cowrieStarted:
            cowrieKeep[sid] = cowrieCarried[sid]
        elif sessionOpen(cowrieSessions[sid], cowrieNow):
            cowrieKeep[sid] = cowrieSessions[sid]

    if cowrieKeep or cowrieCarried:
        openSessions(ECFG, 'write', cowrieKeep)

    return()
