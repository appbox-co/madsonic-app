#!/usr/bin/env python3
"""Exercise a Madsonic image on the builder with Docker and dummy credentials.

Usage: image-tests.py IMAGE

Scenarios (each with its own volume, labelled and removed afterwards):
  fresh         new install with a password containing & # + % " \\ ' $ and a
                space: one installed callback after setup, the account works
                over the API and the web login, admin:admin is refused, no
                secret in logs
  restart       the same container restarted: no setup, no callback
  rejected      the fresh volume marked as a pending install, started with a
                user that does not exist and cannot be created (admin:admin is
                already refused): exit 1 after the 30 s retry delay, no
                callback, no configured marker; started again with the fresh
                account: setup completes, one callback, failure count cleared
  other-admin   that volume again as a pending install, with a second admin
                added: exit 1, no callback, no configured marker
  interrupted   new install killed while it creates the account: the next start
                completes it, one callback
  previous      the 6.3-3 image installs, then this image starts on the same
                volume: no setup, the account works, one callback
  empty         MAD_PASSWORD empty: exits 1 before starting Madsonic, no callback
  admin         new install with MAD_USERNAME=admin and a password containing
                " \\ ' $, non-ASCII letters and a space: the built-in admin
                account gets that password (API and web login), keeps its admin
                role, admin:admin is refused, no second admin account, one callback
  admin-retry   the 6.3-3 image fails with MAD_USERNAME=admin (no callback, the
                install stays pending); this image with MAD_PASSWORD=admin,
                which leaves admin:admin working, fails closed (exit 1, no
                callback); then this image with the real password completes
                the install: one callback, admin uses MAD_PASSWORD, failure
                count cleared
  upgrade       the current published image installs and the customer adds a
                user, then this image starts on the same volume with a different
                MAD_PASSWORD: no setup, both accounts keep their passwords, the
                new MAD_PASSWORD is not applied, one callback; then a restart
In fresh, admin, admin-same, other-admin, interrupted and previous, a probe
tries the default login on the container's own address (the one the Appbox
proxy connects to) from before the start. This image must never accept it
there; the 6.3-3 image is the control.
Callbacks go to a local mock API; api.cylo.net and api.cylo.io resolve to
127.0.0.1 inside every container, so nothing reaches the real API.
"""
import http.cookiejar
import http.server
import importlib.util
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import uuid

spec = importlib.util.spec_from_file_location('registry_check', Path(__file__).with_name('registry-check.py'))
registry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(registry)

if len(sys.argv) != 2:
    raise SystemExit('Usage: image-tests.py IMAGE')
image = sys.argv[1]
run_id = 'madsonic-gate-' + uuid.uuid4().hex[:10]
label = 'appbox.release-gate=' + run_id
containers = []
volumes = []
hidden = []
callbacks = []


def hide(value):
    hidden.append(value)
    hidden.append(value.encode().hex())
    hidden.append(''.join('%' + format(byte, '02x') for byte in value.encode()))
    return value


def redact(text):
    for value in hidden:
        text = text.replace(value, '[redacted]')
    return text


def docker(*args, check=True, timeout=1800):
    result = subprocess.run(['docker', *args], capture_output=True, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError('docker ' + args[0] + ' failed: ' + redact(result.stderr.decode(errors='replace')[-1500:]))
    return result


class Callback(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        target = urllib.parse.urlsplit(self.path)
        match = re.fullmatch(r'/v1/apps/installed/(\d+)', target.path)
        callbacks.append({
            'instance': match.group(1) if match else target.path,
            'query_token': urllib.parse.parse_qs(target.query).get('callback_token', [None])[0],
            'header_token': self.headers.get('X-Cylo-Callback-Token'),
        })
        self.send_response(200 if match else 404)
        self.end_headers()

    def log_message(self, *args):
        pass


gateway = json.loads(docker('network', 'inspect', 'bridge').stdout)[0]['IPAM']['Config'][0]['Gateway']
server = http.server.ThreadingHTTPServer((gateway, 0), Callback)
threading.Thread(target=server.serve_forever, daemon=True).start()
callback_base = 'http://host.docker.internal:' + str(server.server_port)


def volume(suffix):
    name = run_id + '-' + suffix
    docker('volume', 'create', '--label', label, name)
    volumes.append(name)
    return name


def install_env(instance, username, password, email, query_token=None, header_token=None):
    env = {
        'MAD_USERNAME': username,
        'MAD_PASSWORD': password,
        'MAD_EMAIL': email,
        'MAD_URL': 'https://madsonic.example.test',
        'INSTANCE_ID': instance + ('?callback_token=' + query_token if query_token else ''),
        'APPBOX_CALLBACK_BASE': callback_base,
    }
    if header_token:
        env['CALLBACK_TOKEN'] = header_token
    return env


def launch(suffix, selected_image, config_volume, env):
    name = run_id + '-' + suffix
    args = ['create', '--platform', 'linux/amd64', '--name', name, '--label', label, '--init',
            '--add-host', 'host.docker.internal:host-gateway',
            '--add-host', 'api.cylo.net:127.0.0.1', '--add-host', 'api.cylo.io:127.0.0.1',
            '-p', '127.0.0.1::80', '-v', config_volume + ':/config']
    for key, value in env.items():
        args += ['-e', key + '=' + value]
    # Track the name first: a slow create can time out here and still finish.
    containers.append(name)
    docker(*args, selected_image)
    docker('start', name)
    return name


class LoginProbe(threading.Thread):
    """Tries admin:admin on a container's own address, from before its start.

    seen counts the answers: 'closed' (nothing listens), 'accepted', 'refused'
    and 'unclear'.
    """

    def __init__(self, suffix):
        super().__init__(daemon=True)
        self.container = run_id + '-' + suffix
        self.seen = {}
        self.stopping = threading.Event()
        self.start()

    def run(self):
        while not self.stopping.is_set():
            answer = self.ask()
            self.seen[answer] = self.seen.get(answer, 0) + 1
            time.sleep(0.05)

    def ask(self):
        address = docker('inspect', '-f', '{{.NetworkSettings.Networks.bridge.IPAddress}}', self.container,
                         check=False).stdout.decode().strip()
        if not re.fullmatch(r'[0-9.]+', address):
            return 'closed'
        try:
            with urllib.request.urlopen('http://' + address + '/rest2/ping.view?u=admin&p=admin&v=2.6.0&c=cylo&f=json',
                                        timeout=5) as response:
                status = json.loads(response.read())['madsonic-response']['status']
            return 'accepted' if status == 'ok' else 'refused'
        except urllib.error.URLError as error:
            return 'closed' if isinstance(getattr(error, 'reason', None), ConnectionRefusedError) else 'unclear'
        except Exception:
            return 'unclear'

    def finish(self, *expected):
        assert self.is_alive(), 'login probe on ' + self.container + ' stopped early'
        self.stopping.set()
        self.join()
        seen = set(self.seen) - {'unclear'}
        assert seen == set(expected), 'login probe on ' + self.container + ' saw ' + str(self.seen)
        print('PASS login probe ' + self.container[len(run_id) + 1:] + ': ' + str(self.seen), flush=True)


def logs(name, since=None):
    args = ['logs'] + (['--since', since] if since else []) + [name]
    result = subprocess.run(['docker', *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600)
    return result.stdout.decode(errors='replace')


def evidence(name):
    return '\n--- last log lines of ' + name + ' ---\n' + redact('\n'.join(logs(name).splitlines()[-40:]))


def running(name):
    return docker('inspect', '-f', '{{.State.Running}}', name).stdout.decode().strip() == 'true'


def started_at(name):
    return docker('inspect', '-f', '{{.State.StartedAt}}', name).stdout.decode().strip()


def base_url(name):
    return 'http://' + docker('port', name, '80/tcp').stdout.decode().splitlines()[0].strip()


def api_json(name, view, auth_user, auth_password, encode=True, **params):
    query = {'u': auth_user, 'p': ('enc:' + auth_password.encode().hex()) if encode else auth_password,
             'v': '2.6.0', 'c': 'cylo', 'f': 'json', **params}
    url = base_url(name) + '/rest2/' + view + '.view?' + urllib.parse.urlencode(query)
    with urllib.request.urlopen(url, timeout=20) as response:
        return json.loads(response.read())['madsonic-response']


def api(name, view, auth_user, auth_password, encode=True, **params):
    body = api_json(name, view, auth_user, auth_password, encode, **params)
    return body['status'] if body['status'] == 'ok' else 'failed ' + str(body.get('error', {}).get('code'))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def web_login(name, user, password):
    opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    opener.open(base_url(name) + '/login.view', timeout=20).read()
    data = urllib.parse.urlencode({'j_username': user, 'j_password': password}).encode()
    try:
        opener.open(base_url(name) + '/j_spring_security_check', data=data, timeout=20).read()
        return 'no redirect'
    except urllib.error.HTTPError as error:
        return str(error.code) + ' ' + urllib.parse.urlsplit(error.headers.get('Location', '')).path


def wait_api(name, timeout=1800):
    deadline = time.time() + timeout
    last = ''
    while time.time() < deadline:
        if not running(name):
            raise RuntimeError(name + ' stopped while waiting for the API' + evidence(name))
        try:
            api(name, 'ping', 'admin', 'admin')
            return
        except Exception as error:
            last = type(error).__name__
            time.sleep(3)
    raise RuntimeError(name + ' API not ready: ' + last + evidence(name))


def wait_exit(name, timeout):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not running(name):
            return int(docker('inspect', '-f', '{{.State.ExitCode}}', name).stdout.decode().strip())
        time.sleep(2)
    raise RuntimeError(name + ' did not exit' + evidence(name))


def callbacks_for(instance):
    return [c for c in callbacks if c['instance'] == instance]


def wait_callback(name, instance, timeout=1800):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if callbacks_for(instance):
            return
        if not running(name):
            raise RuntimeError(name + ' stopped before its callback' + evidence(name))
        time.sleep(2)
    raise RuntimeError(name + ' sent no installed callback' + evidence(name))


def volume_files(name):
    """Appbox markers present in /config of container NAME (running or stopped)."""
    found = set()
    for marker in ('.appbox_configured', '.appbox_install_pending', '.appbox_setup_failures'):
        if docker('cp', name + ':/config/' + marker, '-', check=False).returncode == 0:
            found.add(marker)
    return found


def mark_pending(config_volume):
    """Turn a finished install's volume into one whose setup has not finished."""
    marker_name = run_id + '-mark-' + secrets.token_hex(3)
    containers.append(marker_name)
    docker('run', '--rm', '--platform', 'linux/amd64', '--name', marker_name, '--label', label,
           '--network', 'none', '-v', config_volume + ':/config', '--entrypoint', 'sh', image, '-c',
           'rm /config/.appbox_configured && touch /config/.appbox_install_pending')


def wait_on_disk(name, username):
    """Wait until a user added to container NAME is in its database files.

    Madsonic's database writes its log with a delay, and `docker stop` ends
    Java without a clean database shutdown.
    """
    deadline = time.time() + 180
    while docker('exec', name, 'grep', '-q', "'" + username + "'", '/config/db/madsonic.log',
                 '/config/db/madsonic.script', check=False).returncode:
        if time.time() > deadline:
            raise RuntimeError('the added user was not written to the database' + evidence(name))
        time.sleep(2)


def check_no_secrets(name):
    text = logs(name)
    text += docker('exec', name, 'cat', '/config/madsonic.log', check=False).stdout.decode(errors='replace')
    leaked = [i for i, value in enumerate(hidden) if value in text]
    assert not leaked, 'secret value(s) in logs of ' + name


def check_runtime(name):
    pid = docker('exec', name, 'pgrep', 'java').stdout.decode().split()[0]
    status = docker('exec', name, 'cat', '/proc/' + pid + '/status').stdout.decode()
    assert re.search(r'^Uid:\s+1000\s+1000\s+1000\s+1000$', status, re.M), 'Madsonic is not running as UID 1000'


try:
    details = json.loads(docker('image', 'inspect', image).stdout)[0]
    assert details['Architecture'] == 'amd64' and details['Os'] == 'linux'
    assert details['Config']['Cmd'] == ['/sbin/tini', '--', 'start.sh'], details['Config']['Cmd']
    script = docker('run', '--rm', '--network', 'none', '--entrypoint', 'sh', image, '-c',
                    'sh -n /usr/local/bin/start.sh && cat /usr/local/bin/start.sh').stdout
    assert b'set -x' not in script.replace(b'Do not add `set -x`', b'')
    print('PASS static: linux/amd64, unchanged command, start.sh parses, no set -x', flush=True)

    # The current image takes longest; start it first.
    legacy_password = hide('Legacy' + secrets.token_hex(6))
    legacy_volume = volume('upgrade')
    legacy_env = install_env('900000731', 'legacyuser', legacy_password, 'legacy@example.com')
    baseline = launch('baseline', registry.CURRENT, legacy_volume, legacy_env)

    empty_volume = volume('empty')
    empty = launch('empty', image, empty_volume,
                   install_env('900000732', 'emptyuser', '', 'empty@example.com', hide(secrets.token_urlsafe(16))))
    assert wait_exit(empty, 900) == 1, 'empty MAD_PASSWORD did not exit 1'
    assert 'MAD_USERNAME and MAD_PASSWORD must be set' in logs(empty)
    assert 'STARTING JAVA' not in logs(empty)
    assert volume_files(empty) == set()
    print('PASS empty: exits 1 before starting Madsonic; nothing marked', flush=True)

    # The 6.3-3 setup that leaves MAD_USERNAME=admin installs pending.
    admin_retry_password = hide('Retry"\\\'$' + secrets.token_hex(6))
    admin_retry_env = install_env('900000733', 'admin', admin_retry_password, 'retry@example.com',
                                  hide(secrets.token_urlsafe(16)))
    admin_retry_volume = volume('admin-retry')
    admin_old = launch('admin-old', registry.PREVIOUS, admin_retry_volume, admin_retry_env)

    admin_password = hide('Adm"\\\'$ äöü€ ' + secrets.token_hex(6) + ' &#+%=?;')
    admin_query = hide(secrets.token_urlsafe(18))
    admin_header = hide(secrets.token_urlsafe(18))
    admin_probe = LoginProbe('admin')
    admin_fresh = launch('admin', image, volume('admin'),
                         install_env('900000735', 'admin', admin_password, 'owner@example.com',
                                     admin_query, admin_header))

    fresh_password = hide('Gate&#+% "\\\'$' + hide(secrets.token_hex(6)) + ' =?;')
    fresh_query = hide(secrets.token_urlsafe(18))
    fresh_header = hide(secrets.token_urlsafe(18))
    fresh_volume = volume('fresh')
    fresh_probe = LoginProbe('fresh')
    fresh = launch('fresh', image, fresh_volume,
                   install_env('900000734', 'releasegate', fresh_password, 'gate+test@example.com',
                               fresh_query, fresh_header))

    assert wait_exit(admin_old, 1800) == 1, '6.3-3 with MAD_USERNAME=admin did not exit 1'
    assert 'the default admin login is still accepted' in logs(admin_old), evidence(admin_old)
    assert not callbacks_for('900000733'), '6.3-3 sent a callback after its failed setup'
    assert volume_files(admin_old) == {'.appbox_install_pending'}
    check_no_secrets(admin_old)
    print('PASS admin-retry (6.3-3): MAD_USERNAME=admin fails, exit 1, no callback, install left pending',
          flush=True)

    # With MAD_PASSWORD=admin the web password change leaves admin:admin
    # working, so this image must fail closed on its admin branch too.
    same_probe = LoginProbe('admin-same')
    same = launch('admin-same', image, admin_retry_volume,
                  install_env('900000738', 'admin', 'admin', 'same@example.com'))
    assert wait_exit(same, 1800) == 1, 'admin setup that left admin:admin working did not exit 1'
    same_probe.finish('closed')
    same_logs = logs(same)
    assert 'SETTING THE PASSWORD OF THE BUILT-IN ADMIN ACCOUNT' in same_logs, evidence(same)
    assert 'the default admin login is still accepted (ok)' in same_logs, evidence(same)
    assert not callbacks_for('900000738'), 'callback sent while admin:admin still works'
    assert volume_files(same) == {'.appbox_install_pending', '.appbox_setup_failures'}
    admin_retry = launch('admin-retry', image, admin_retry_volume, admin_retry_env)
    print('PASS admin-same: admin:admin still accepted after the admin branch, exit 1, no callback, '
          'no configured marker', flush=True)

    wait_callback(fresh, '900000734')
    wait_api(fresh)
    fresh_probe.finish('closed', 'refused')
    sent = callbacks_for('900000734')
    assert len(sent) == 1, sent
    assert sent[0]['query_token'] == fresh_query and sent[0]['header_token'] == fresh_header
    assert api(fresh, 'ping', 'releasegate', fresh_password) == 'ok'
    assert api(fresh, 'ping', 'releasegate', fresh_password, encode=False) == 'ok'
    assert api(fresh, 'ping', 'releasegate', fresh_password.split('&')[0]) == 'failed 40'
    assert api(fresh, 'ping', 'admin', 'admin') == 'failed 40'
    assert web_login(fresh, 'releasegate', fresh_password) == '302 /index.view'
    assert web_login(fresh, 'admin', 'admin') != '302 /index.view'
    user = urllib.request.urlopen(base_url(fresh) + '/rest2/getUser.view?' + urllib.parse.urlencode({
        'u': 'releasegate', 'p': 'enc:' + fresh_password.encode().hex(), 'v': '2.6.0', 'c': 'cylo', 'f': 'json',
        'username': 'releasegate'}), timeout=20)
    user = json.loads(user.read())['madsonic-response']['user']
    assert user['adminRole'] is True and user['email'] == 'gate+test@example.com', user
    assert 'Madsonic setup verified' in logs(fresh)
    assert volume_files(fresh) == {'.appbox_configured'}
    check_runtime(fresh)
    check_no_secrets(fresh)
    print('PASS fresh: special-character password works (API and web), admin:admin refused, '
          'one authenticated callback after verification, no secrets in logs', flush=True)

    docker('restart', '--time', '30', fresh)
    since = started_at(fresh)
    wait_api(fresh)
    time.sleep(20)
    after = logs(fresh, since)
    assert 'Madsonic is already set up.' in after and 'ADDING NEW ADMIN USER' not in after, redact(after[-3000:])
    assert len(callbacks_for('900000734')) == 1, 'restart sent another callback'
    assert api(fresh, 'ping', 'releasegate', fresh_password) == 'ok'
    assert api(fresh, 'ping', 'admin', 'admin') == 'failed 40'
    check_runtime(fresh)
    check_no_secrets(fresh)
    print('PASS restart: no setup, no callback, account unchanged', flush=True)
    docker('stop', '--time', '30', fresh)

    # Turn the fresh volume back into a pending install. admin:admin is already
    # refused there, so a user that does not exist yet cannot be created.
    mark_pending(fresh_volume)
    rejected = launch('rejected', image, fresh_volume,
                      install_env('900000736', 'nosuchuser', hide('Rejected' + secrets.token_hex(6)),
                                  'rejected@example.com'))
    deadline = time.time() + 1800
    while 'Failed setup attempt 1; retrying in 30s.' not in logs(rejected):
        if time.time() > deadline or not running(rejected):
            raise RuntimeError('rejected setup did not report its retry delay' + evidence(rejected))
        time.sleep(1)
    failed_at = time.time()
    assert wait_exit(rejected, 300) == 1, 'rejected setup did not exit 1'
    assert time.time() - failed_at >= 25, 'rejected setup exited without waiting'
    assert 'the nosuchuser account cannot log in (failed 40)' in logs(rejected), evidence(rejected)
    assert not callbacks_for('900000736'), 'callback sent after a rejected setup'
    assert volume_files(rejected) == {'.appbox_install_pending', '.appbox_setup_failures'}
    check_no_secrets(rejected)
    retried = launch('rejected-retry', image, fresh_volume,
                     install_env('900000737', 'releasegate', fresh_password, 'gate+test@example.com'))
    wait_callback(retried, '900000737')
    wait_api(retried)
    assert len(callbacks_for('900000737')) == 1
    assert 'Madsonic setup verified' in logs(retried), evidence(retried)
    assert volume_files(retried) == {'.appbox_configured'}
    assert api(retried, 'ping', 'releasegate', fresh_password) == 'ok'
    assert api(retried, 'ping', 'admin', 'admin') == 'failed 40'
    check_no_secrets(retried)
    assert api(retried, 'createUser', 'releasegate', fresh_password, username='second admin',
               password='enc:' + hide('Second' + secrets.token_hex(6)).encode().hex(), email='second@example.com',
               adminRole='true') == 'ok'
    wait_on_disk(retried, 'second admin')
    docker('stop', '--time', '30', retried)
    print('PASS rejected: exit 1 after the 30 s retry delay, no callback, no configured marker; '
          'the next attempt completes, one callback, failure count cleared', flush=True)

    # The same volume as a pending install that already has another admin.
    mark_pending(fresh_volume)
    other_probe = LoginProbe('other-admin')
    other_admin = launch('other-admin', image, fresh_volume,
                         install_env('900000739', 'releasegate', fresh_password, 'gate+test@example.com'))
    assert wait_exit(other_admin, 1800) == 1, 'an install with another admin did not exit 1'
    other_probe.finish('closed')
    assert 'Madsonic has 3 administrators instead of 2' in logs(other_admin), evidence(other_admin)
    assert not callbacks_for('900000739'), 'callback sent for an install with another admin'
    assert volume_files(other_admin) == {'.appbox_install_pending', '.appbox_setup_failures'}
    print('PASS other-admin: a pending install with another admin exits 1, no callback, no configured marker', flush=True)

    interrupted_probe = LoginProbe('interrupted')
    interrupted = launch('interrupted', image, volume('interrupted'),
                         install_env('900000740', 'releasegate', fresh_password, 'gate+test@example.com'))
    deadline = time.time() + 1800
    while 'ADDING NEW ADMIN USER' not in logs(interrupted):
        if time.time() > deadline or not running(interrupted):
            raise RuntimeError('interrupted setup did not reach the account' + evidence(interrupted))
        time.sleep(0.2)
    docker('kill', interrupted)
    assert volume_files(interrupted) == {'.appbox_install_pending'}
    docker('start', interrupted)
    wait_callback(interrupted, '900000740')
    wait_api(interrupted)
    interrupted_probe.finish('closed', 'refused')
    assert len(callbacks_for('900000740')) == 1
    assert api(interrupted, 'ping', 'releasegate', fresh_password) == 'ok'
    assert volume_files(interrupted) == {'.appbox_configured'}
    check_no_secrets(interrupted)
    docker('stop', '--time', '30', interrupted)
    print('PASS interrupted: setup killed part-way completes on the next start, one callback', flush=True)

    previous_volume = volume('previous')
    previous_password = hide('Previous' + secrets.token_hex(6))
    previous_env = install_env('900000741', 'previoususer', previous_password, 'previous@example.com')
    previous_probe = LoginProbe('previous')
    previous = launch('previous', registry.PREVIOUS, previous_volume, previous_env)
    wait_callback(previous, '900000741')
    wait_api(previous)
    previous_probe.finish('closed', 'accepted', 'refused')
    docker('stop', '--time', '30', previous)
    assert volume_files(previous) == {'.appbox_configured'}
    replaced = launch('previous-new', image, previous_volume, dict(previous_env, INSTANCE_ID='900000742'))
    wait_callback(replaced, '900000742')
    wait_api(replaced)
    assert 'Madsonic is already set up.' in logs(replaced), evidence(replaced)
    assert api(replaced, 'ping', 'previoususer', previous_password) == 'ok'
    assert api(replaced, 'ping', 'admin', 'admin') == 'failed 40'
    docker('stop', '--time', '30', replaced)
    print('PASS previous: a 6.3-3 install keeps its account, no setup, one callback', flush=True)

    wait_callback(admin_fresh, '900000735')
    wait_api(admin_fresh)
    admin_probe.finish('closed', 'refused')
    sent = callbacks_for('900000735')
    assert len(sent) == 1, sent
    assert sent[0]['query_token'] == admin_query and sent[0]['header_token'] == admin_header
    admin_logs = logs(admin_fresh)
    assert 'SETTING THE PASSWORD OF THE BUILT-IN ADMIN ACCOUNT' in admin_logs, evidence(admin_fresh)
    assert 'ADDING NEW ADMIN USER' not in admin_logs and 'Madsonic setup verified' in admin_logs
    assert api(admin_fresh, 'ping', 'admin', admin_password) == 'ok'
    assert api(admin_fresh, 'ping', 'admin', admin_password, encode=False) == 'ok'
    assert api(admin_fresh, 'ping', 'admin', 'admin') == 'failed 40'
    assert web_login(admin_fresh, 'admin', admin_password) == '302 /index.view'
    assert web_login(admin_fresh, 'admin', 'admin') != '302 /index.view'
    users = api_json(admin_fresh, 'getUsers', 'admin', admin_password)['users']['user']
    users = users if isinstance(users, list) else [users]
    # Madsonic also ships the non-admin accounts default, guest and node.
    assert [u['username'] for u in users if u['adminRole']] == ['admin'], users
    assert volume_files(admin_fresh) == {'.appbox_configured'}
    check_runtime(admin_fresh)
    check_no_secrets(admin_fresh)
    docker('stop', '--time', '30', admin_fresh)
    print('PASS admin: the built-in admin account has MAD_PASSWORD (API and web) and its admin role, '
          'admin:admin refused, no second admin account, one authenticated callback', flush=True)

    wait_callback(admin_retry, '900000733')
    wait_api(admin_retry)
    assert len(callbacks_for('900000733')) == 1
    assert 'SETTING THE PASSWORD OF THE BUILT-IN ADMIN ACCOUNT' in logs(admin_retry), evidence(admin_retry)
    assert api(admin_retry, 'ping', 'admin', admin_retry_password) == 'ok'
    assert api(admin_retry, 'ping', 'admin', 'admin') == 'failed 40'
    assert web_login(admin_retry, 'admin', admin_retry_password) == '302 /index.view'
    assert volume_files(admin_retry) == {'.appbox_configured'}
    check_no_secrets(admin_retry)
    docker('stop', '--time', '30', admin_retry)
    print('PASS admin-retry: this image completes the pending 6.3-3 install, one callback, '
          'admin uses MAD_PASSWORD, admin:admin refused', flush=True)

    deadline = time.time() + 2400
    while logs(baseline).count('STARTING JAVA') < 2:
        if time.time() > deadline or not running(baseline):
            raise RuntimeError('current image did not finish its setup' + evidence(baseline))
        time.sleep(5)
    wait_api(baseline)
    assert api(baseline, 'ping', 'legacyuser', legacy_password) == 'ok'
    assert api(baseline, 'ping', 'admin', 'admin') == 'failed 40'
    # The customer adds a user. (Madsonic's changePassword.view stores a
    # password that no longer logs in, so it cannot stand in for a customer
    # changing theirs in the web UI.)
    other_password = hide('Other' + secrets.token_hex(6))
    assert api(baseline, 'createUser', 'legacyuser', legacy_password, username='otheruser',
               password='enc:' + other_password.encode().hex(), email='other@example.com') == 'ok'
    assert api(baseline, 'ping', 'otheruser', other_password) == 'ok'
    wait_on_disk(baseline, 'otheruser')
    docker('stop', '--time', '30', baseline)
    assert volume_files(baseline) == set()

    # MAD_PASSWORD no longer matches the account, as after a password change
    # in Madsonic. Setup must not run, so this value must not be applied.
    changed_env = dict(legacy_env, MAD_PASSWORD=hide('Changed' + secrets.token_hex(6)))
    upgraded = launch('upgraded', image, legacy_volume, changed_env)
    wait_callback(upgraded, '900000731', timeout=900)
    wait_api(upgraded)
    up_logs = logs(upgraded)
    assert 'Existing Madsonic database found; keeping its users.' in up_logs
    assert 'ADDING NEW ADMIN USER' not in up_logs
    assert len(callbacks_for('900000731')) == 1
    assert api(upgraded, 'ping', 'legacyuser', legacy_password) == 'ok'
    assert api(upgraded, 'ping', 'otheruser', other_password) == 'ok'
    assert api(upgraded, 'ping', 'legacyuser', changed_env['MAD_PASSWORD']) == 'failed 40'
    assert api(upgraded, 'ping', 'admin', 'admin') == 'failed 40'
    assert web_login(upgraded, 'legacyuser', legacy_password) == '302 /index.view'
    assert volume_files(upgraded) == {'.appbox_configured'}
    check_runtime(upgraded)
    check_no_secrets(upgraded)
    docker('restart', '--time', '30', upgraded)
    since = started_at(upgraded)
    wait_api(upgraded)
    time.sleep(20)
    assert 'Madsonic is already set up.' in logs(upgraded, since)
    assert len(callbacks_for('900000731')) == 1, 'restart after upgrade sent another callback'
    assert api(upgraded, 'ping', 'legacyuser', legacy_password) == 'ok'
    print('PASS upgrade from the current image: users and passwords kept, MAD_PASSWORD not applied, no setup, '
          'one callback, restart quiet', flush=True)
    print('PASS image tests', flush=True)
except Exception as error:
    where = traceback.extract_tb(error.__traceback__)[-1]
    print('FAIL image tests (line ' + str(where.lineno) + ': ' + redact(where.line or '') + '): '
          + type(error).__name__ + ': ' + redact(str(error)), flush=True)
    raise SystemExit(1)
finally:
    for name in reversed(containers):
        try:
            inspected = docker('inspect', '--format', '{{index .Config.Labels "appbox.release-gate"}}', name, check=False)
            if inspected.returncode and b'no such' in inspected.stderr.lower():
                continue
            found = inspected.stdout.decode().strip()
            if found != run_id:
                raise RuntimeError('Container cleanup identity mismatch')
            docker('rm', '-f', name)
        except Exception as error:
            print('Cleanup requires attention:', name, type(error).__name__, flush=True)
    for name in volumes:
        try:
            found = docker('volume', 'inspect', '--format', '{{index .Labels "appbox.release-gate"}}', name).stdout.decode().strip()
            if found != run_id:
                raise RuntimeError('Volume cleanup identity mismatch')
            docker('volume', 'rm', name)
        except Exception as error:
            print('Cleanup requires attention:', name, type(error).__name__, flush=True)
    server.shutdown()
