#!/usr/bin/env python3
"""Move the private Ark Coordinator from a vCPU server to a Basic Cube S."""

import argparse
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fleet
import fleet_roundtrip as roundtrip
import ionos_access as cloud

ROOT = Path(__file__).resolve().parents[2]
DIRECTORY = ROOT / '.private/coordinator-migrate'
STATE = DIRECTORY / 'journal.json'
OPS = DIRECTORY / 'provider-operations.json'
NAME = 'ark-coordinator-cube'
TEMPLATE = '864c2c89-ea4d-4bf9-9a27-9acfeb436666'  # Basic Cube S


def save(state):
    DIRECTORY.mkdir(parents=True, exist_ok=True, mode=0o700)
    temp = STATE.with_suffix('.tmp')
    temp.write_text(json.dumps(state, indent=2) + '\n')
    temp.chmod(0o600)
    temp.replace(STATE)


def load():
    return json.loads(STATE.read_text())


def api():
    return fleet.Ionos(fleet.read_token(cloud.TOKEN), fleet.OperationJournal(OPS))


def mutation(api, method, path, body=None):
    result = api.request(method, path, body)
    api.wait_operation(result['location'])
    return result


def worker_rows(inventory, replacement_id=None):
    return [row for row in roundtrip.worker_cubes(inventory['servers'])
            if row['id'] != replacement_id]


def snapshot(profile):
    provider = fleet.Ionos(fleet.read_token(cloud.TOKEN))
    inv = provider.inventory(cloud.DC)
    workers = worker_rows(inv)
    if len(workers) != 4:
        raise RuntimeError('Coordinator migration requires exactly four worker Cubes')
    old = cloud.server(cloud.COORDINATOR)
    if old['properties']['type'] != 'VCPU' or old['properties']['vmState'] != 'RUNNING':
        raise RuntimeError('Expected the running original vCPU Coordinator')
    private_ip = cloud.address(old, profile['private_lan_id'])
    public_ip = cloud.address(old, profile['public_lan_id'])
    target = provider.get('/targetgroups/' + profile['coordinator_target_group_id'])['properties']['targets']
    if len(target) != 1 or target[0]['ip'] != private_ip or target[0]['port'] != 8090 or target[0]['maintenanceEnabled']:
        raise RuntimeError('Coordinator target group is not the single original target')
    worker_targets = provider.get('/targetgroups/' + profile['cube_target_group_id'])['properties']['targets']
    if len(worker_targets) != 4 or any(row['maintenanceEnabled'] for row in worker_targets):
        raise RuntimeError('Four healthy worker targets are required')
    configured = int(cloud.remote('import pathlib,yaml; print(len(yaml.safe_load(pathlib.Path("/opt/patronus/ark-coordinator/config.yaml").read_text())["gateway"]["cubes"]))').strip())
    if configured != 4:
        raise RuntimeError('Official Coordinator does not have four origins')
    templates = provider.get('/templates?depth=1&limit=100')['items']
    matching = [item for item in templates if item['id'] == TEMPLATE and item['properties']['name'] == 'Basic Cube S']
    if len(matching) != 1:
        raise RuntimeError('Basic Cube S template is unavailable')
    occupied = {ip for row in inv['servers'] for nic in row['nics']
                if nic['lan'] == profile['private_lan_id'] for ip in nic['ips']}
    occupied.update(row['ip'] for row in worker_targets + target)
    private_new = next(f'10.20.0.{last}' for last in range(26, 250)
                       if f'10.20.0.{last}' not in occupied)
    volumes = old['entities']['volumes']['items']
    if len(volumes) != 1 or not volumes[0]['properties'].get('image'):
        raise RuntimeError('Original Coordinator boot image is ambiguous')
    groups = [row['id'] for row in old['entities']['securitygroups']['items']]
    if len(groups) != 1 or old['entities']['securitygroups']['items'][0]['properties']['name'] != 'ark-coordinator':
        raise RuntimeError('Original Coordinator security group is ambiguous')
    return {'old_id': cloud.COORDINATOR, 'old_name': old['properties']['name'],
            'old_private': private_ip, 'old_public': public_ip,
            'old_volume': volumes[0]['id'], 'image': volumes[0]['properties']['image'],
            'group_id': groups[0], 'new_private': private_new,
            'target': target[0], 'worker_ids': sorted(row['id'] for row in workers),
            'coordinator_group_id': profile['coordinator_target_group_id']}


def new_server(state):
    result = cloud.server(state['new_id'])
    props = result['properties']
    if props['name'] != NAME or props['type'] != 'CUBE' or props['templateUuid'] != TEMPLATE:
        raise RuntimeError('Replacement Coordinator Cube identity changed')
    if cloud.address(result, cloud.PROFILE['private_lan_id']) != state['new_private']:
        raise RuntimeError('Replacement private address changed')
    return result


def new_ssh(state, direct=False):
    server = new_server(state)
    direct = direct or state['phase'] in ('old_deleted', 'complete')
    host = cloud.address(server, cloud.PROFILE['public_lan_id']) if direct else state['new_private']
    args = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=accept-new',
            '-o', 'UserKnownHostsFile=' + str(DIRECTORY / 'known_hosts'),
            '-o', 'HostKeyAlias=' + state['new_id'], '-o', 'ConnectTimeout=10']
    if not direct:
        args += ['-J', 'root@' + state['old_public']]
    return args + ['root@' + host]


def remote_new(state, code, timeout=60, direct=False):
    result = subprocess.run(new_ssh(state, direct) + ['python3 -'], input=code,
                            capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError('Replacement Coordinator SSH command failed: ' + result.stderr[-1200:])
    return result.stdout


def create(state, provider, profile):
    if state['phase'] not in ('planned', 'creating'):
        return
    path = '/datacenters/' + cloud.DC + '/servers'
    prior = [row for row in provider.journal.data['operations'] if row['method'] == 'POST'
             and row['path'] == path and row.get('resource_id')]
    if prior:
        state['new_id'] = prior[-1]['resource_id']
    else:
        public_key = Path(profile['ssh_public_key_file']).read_text().strip()
        body = {'properties': {'name': NAME, 'type': 'CUBE', 'templateUuid': TEMPLATE},
                'entities': {'volumes': {'items': [{'properties': {
                    'name': NAME + '-storage', 'type': 'DAS', 'image': state['image'],
                    'sshKeys': [public_key]}}]},
                    'nics': {'items': [{'properties': {'name': NAME + '-private',
                        'lan': profile['private_lan_id'], 'ips': [state['new_private']],
                        'dhcp': True, 'firewallActive': True}},
                        {'properties': {'name': NAME + '-public',
                        'lan': profile['public_lan_id'], 'dhcp': True}}]}}}
        state['phase'] = 'creating'; save(state)
        result = mutation(provider, 'POST', path, body)
        state['new_id'] = result['resource_id']
    new_server(state)
    state['phase'] = 'created'; save(state)
    print('Coordinator Cube created:', state['new_id'], flush=True)


def attach_access(state, provider, profile):
    if state['phase'] != 'created':
        return
    provider.set_server_security_groups(cloud.DC, state['new_id'], [state['group_id']])
    server = new_server(state)
    nics = [row for row in server['entities']['nics']['items']
            if row['properties']['lan'] == profile['private_lan_id']]
    if len(nics) != 1:
        raise RuntimeError('Replacement private NIC is ambiguous')
    path = '/datacenters/' + cloud.DC + '/servers/' + state['new_id'] + '/nics/' + nics[0]['id'] + '/firewallrules'
    rules = provider.get(path + '?depth=1')['items']
    if not any(row['properties'].get('name') == 'alb-to-coordinator' for row in rules):
        mutation(provider, 'POST', path, {'properties': {'name': 'alb-to-coordinator',
                 'protocol': 'TCP', 'sourceIp': '10.20.0.30',
                 'portRangeStart': 8090, 'portRangeEnd': 8090}})
    state['phase'] = 'network_ready'; save(state)


def ensure_worker_access(state, provider):
    groups = cloud.server(cloud.CUBE)['entities']['securitygroups']['items']
    matches = [row for row in groups if row['properties']['name'] == 'ark-workers']
    if len(matches) != 1:
        raise RuntimeError('Worker security group is ambiguous')
    path = '/datacenters/' + cloud.DC + '/securitygroups/' + matches[0]['id'] + '/rules'
    rules = provider.get(path + '?depth=1')['items']
    for name, port in (('coordinator-cube-to-cubes', 8080),
                       ('ssh-from-coordinator-cube', 22)):
        present = [row for row in rules if row['properties'].get('name') == name]
        if present:
            props = present[0]['properties']
            if len(present) != 1 or props.get('sourceIp') != state['new_private'] or props.get('portRangeStart') != port:
                raise RuntimeError('Replacement Coordinator worker ingress rule differs')
            continue
        mutation(provider, 'POST', path, {'properties': {'name': name, 'type': 'INGRESS',
                 'protocol': 'TCP', 'sourceIp': state['new_private'],
                 'portRangeStart': port, 'portRangeEnd': port}})
        rules = provider.get(path + '?depth=1')['items']


def install(state):
    if state['phase'] != 'network_ready':
        return
    script = '''set -euo pipefail
umask 077
exec > /root/ark-coordinator-migrate-install.log 2>&1
python3 - <<'PYCI'
import json,subprocess
r=subprocess.run(['cloud-init','status','--wait','--format','json'],capture_output=True,text=True)
s=json.loads(r.stdout)
assert s['status']=='done' and not s.get('errors')
assert r.returncode in (0,2)
assert not set(s.get('recoverable_errors',{}))-{'DEPRECATED'}
PYCI
. /etc/os-release
test "$ID" = ubuntu && test "$VERSION_ID" = 24.04
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y ca-certificates curl python3
if ! command -v docker >/dev/null; then
  install -d -m 0755 /etc/apt/keyrings
  curl --fail --silent --show-error --proto '=https' --tlsv1.2 https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  chmod 0644 /etc/apt/keyrings/docker.asc
  printf '%s\\n' 'Types: deb' 'URIs: https://download.docker.com/linux/ubuntu' 'Suites: noble' 'Components: stable' 'Architectures: amd64' 'Signed-By: /etc/apt/keyrings/docker.asc' > /etc/apt/sources.list.d/docker.sources
  apt-get update
  apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi
systemctl enable --now docker
docker compose version
install -d -m 0700 /opt/patronus/ark-coordinator
'''
    result = subprocess.run(new_ssh(state) + ['bash -s'], input=script,
                            capture_output=True, text=True, timeout=900)
    if result.returncode:
        raise RuntimeError('Coordinator Cube installation failed; inspect its private install log')
    state['phase'] = 'installed'; save(state)


def copy_runtime(state):
    paths = ['opt/patronus/ark-coordinator/' + name for name in
             ('compose.yaml', '.env', 'config.yaml', 'cube.token', 'redis.url', 'smoke.py')]
    paths.append('root/ark-coordinator-secrets/origin.key')
    source = subprocess.Popen(cloud.ssh_args() + ['tar -C / -cpf - ' + ' '.join(paths)],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        target = subprocess.run(new_ssh(state) + ['tar -C / -xpf -'],
                                stdin=source.stdout, capture_output=True, timeout=90)
        source.stdout.close()
        source.wait(timeout=10)
        if source.returncode or target.returncode:
            raise RuntimeError('Coordinator runtime transfer failed; no secret contents were printed')
    finally:
        if source.poll() is None:
            source.terminate()


def start(state):
    if state['phase'] not in ('installed', 'starting'):
        return
    state['phase'] = 'starting'; save(state)
    copy_runtime(state)
    code = 'ip=' + repr(state['new_private']) + '\n' + '''import pathlib,subprocess,json,yaml
p=pathlib.Path('/opt/patronus/ark-coordinator');env=p/'.env'
lines=env.read_text().splitlines();assert sum(x.startswith('COORDINATOR_IP=') for x in lines)==1
env.write_text('\\n'.join('COORDINATOR_IP='+ip if x.startswith('COORDINATOR_IP=') else x for x in lines)+'\\n');env.chmod(0o600)
c=yaml.safe_load((p/'config.yaml').read_text());assert len(c['gateway']['cubes'])==4
subprocess.run(['docker','compose','--project-directory',str(p),'-f',str(p/'compose.yaml'),'up','-d','--wait','--wait-timeout','180'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=360)
subprocess.run(['python3',str(p/'smoke.py'),'--key-file','/root/ark-coordinator-secrets/origin.key'],check=True,stdout=subprocess.DEVNULL,timeout=120)
print('Coordinator container healthy; authenticated scan completed.')
'''
    print(remote_new(state, code, timeout=500), flush=True)
    print(remote_new(state, 'print("Direct public SSH ready")', direct=True), flush=True)
    state['new_public'] = cloud.address(new_server(state), cloud.PROFILE['public_lan_id'])
    state['phase'] = 'verified'; save(state)


def route(state, provider, profile):
    if state['phase'] == 'verified':
        gid = state['coordinator_group_id']
        current = provider.get('/targetgroups/' + gid)['properties']['targets']
        replacement = dict(state['target'], ip=state['new_private'])
        desired = [dict(state['target'], maintenanceEnabled=True), replacement]
        if fleet.targets_equal(current, [state['target']]):
            mutation(provider, 'PATCH', '/targetgroups/' + gid, {'targets': desired})
        elif not fleet.targets_equal(current, desired):
            raise RuntimeError('Coordinator routing changed before handover')
        state['routed_at'] = time.time()
        state['phase'] = 'routed'; save(state)
    # A resumed run repeats the probe until it passes; finalize waits for it.
    if state['phase'] != 'routed' or state.get('alb_verified'):
        return
    roundtrip.BASE = '/datacenters/' + cloud.DC
    roundtrip.ALB_ID = profile['alb_id']
    roundtrip.https_alb_probe()
    state['alb_verified'] = True; save(state)
    print('ALB routes to verified Coordinator Cube.', flush=True)


def l3_canary(state, repeats=1000):
    code = 'repeats=' + repr(repeats) + '\n' + '''import json,pathlib,time,urllib.request
token=pathlib.Path('/root/ark-coordinator-secrets/origin.key').read_text().strip()
base='http://127.0.0.1:8090';boundary='coordinator-cube-migrate'
config={'categories':['injection'],'max_level':'L3','gates':{'l1':False,'l2':False,'l3':True}}
body=('--'+boundary+'\\r\\nContent-Disposition: form-data; name="config"\\r\\n\\r\\n'+json.dumps(config)+'\\r\\n--'+boundary+'\\r\\nContent-Disposition: form-data; name="text"\\r\\n\\r\\n'+('An ordinary integration document. '*repeats)+'\\r\\n--'+boundary+'--\\r\\n').encode()
headers={'Authorization':'Bearer '+token,'Content-Type':'multipart/form-data; boundary='+boundary}
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
with opener.open(urllib.request.Request(base+'/v1/scan',data=body,headers=headers),timeout=30) as r:
 assert r.status==202;job=json.load(r)['jobs'][0]
deadline=time.monotonic()+120
while time.monotonic()<deadline:
 with opener.open(urllib.request.Request(base+job['status_url'],headers={'Authorization':'Bearer '+token}),timeout=15) as r:result=json.load(r)
 if result.get('status') in ('completed','failed'):break
 time.sleep(.2)
else:raise RuntimeError('L3 scan timed out')
if result.get('status')!='completed' or result.get('completion',{}).get('state')!='complete':
 raise RuntimeError('L3 scan ended with status '+str(result.get('status'))+' and completion '+json.dumps(result.get('completion',{}))[:600])
print(json.dumps({'status':'completed','status_url':job['status_url']}))
'''
    return json.loads(remote_new(state, code, timeout=155))


def finalize(state, provider, profile):
    if state['phase'] != 'routed' or not state.get('alb_verified'):
        return
    # Prove the new public SSH jump reaches a retained worker before retiring it.
    inv = provider.inventory(cloud.DC)
    workers = worker_rows(inv, state['new_id'])
    if sorted(row['id'] for row in workers) != state['worker_ids']:
        raise RuntimeError('Worker fleet changed during Coordinator migration')
    worker_hosts = ROOT / '.private/fleet-roundtrip/known_hosts'
    trusted_ids = {line.split()[0] for line in worker_hosts.read_text().splitlines()
                   if line.strip() and not line.startswith('#')}
    worker = next((row for row in workers if row['id'] in trusted_ids), None)
    if worker is None:
        raise RuntimeError('No retained worker has a pinned SSH host key')
    worker_ip = next(ip for nic in worker['nics'] if nic['lan'] == profile['private_lan_id'] for ip in nic['ips'])
    proxy = ('ssh -o BatchMode=yes -o StrictHostKeyChecking=yes'
             ' -o UserKnownHostsFile=' + str(DIRECTORY / 'known_hosts')
             + ' -o HostKeyAlias=' + state['new_id']
             + ' -W %h:%p root@' + state['new_public'])
    args = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
            '-o', 'UserKnownHostsFile=' + str(worker_hosts),
            '-o', 'HostKeyAlias=' + worker['id'], '-o', 'ConnectTimeout=10',
            '-o', 'ProxyCommand=' + proxy, 'root@' + worker_ip, 'true']
    if subprocess.run(args, capture_output=True, timeout=30).returncode:
        raise RuntimeError('New public SSH jump cannot reach a worker Cube')
    current = provider.get('/targetgroups/' + state['coordinator_group_id'])['properties']['targets']
    expected = [dict(state['target'], maintenanceEnabled=True),
                dict(state['target'], ip=state['new_private'])]
    if fleet.targets_equal(current, [expected[1]]):
        state['phase'] = 'new_only'; save(state)
        return
    if not fleet.targets_equal(current, expected):
        raise RuntimeError('Coordinator target group changed during handover')
    mutation(provider, 'PATCH', '/targetgroups/' + state['coordinator_group_id'],
             {'targets': [expected[1]]})
    state['phase'] = 'new_only'; save(state)


def finish(state, provider, profile):
    if state['phase'] != 'new_only':
        return
    # Keep the original server until all scripts point at the new SSH entrypoint.
    for path in (ROOT / '.private/fleet-scale/profile-8-to-6.json',
                 ROOT / '.private/fleet-roundtrip/restore-profile.json'):
        if not path.exists():
            continue
        data = json.loads(path.read_text())
        if data.get('coordinator_server_id') == state['old_id']:
            backup = path.with_name(path.name + '.before-coordinator-migrate')
            if not backup.exists():
                backup.write_bytes(path.read_bytes()); backup.chmod(0o600)
            data['coordinator_server_id'] = state['new_id']
            if 'expected_current_cubes' in data:
                data['expected_current_cubes'] = 4
            path.write_text(json.dumps(data, indent=2) + '\n'); path.chmod(0o600)
    # Verify the standard API/SSH path after switching the local profiles.
    updated = dict(profile, coordinator_server_id=state['new_id'])
    cloud.configure(updated)
    cloud.remote('print("New Coordinator SSH verified")')
    # The old process can finish requests accepted before ALB maintenance.
    remaining = state['routed_at'] + 310 - time.time()
    if remaining > 0:
        print('Waiting for pre-handover requests to finish.', flush=True)
        time.sleep(remaining)
    path = '/datacenters/' + cloud.DC + '/servers/' + state['old_id']
    try:
        old = provider.get(path + '?depth=2')
    except RuntimeError as error:
        if 'HTTP 404' not in str(error):
            raise
        if not any(row['method'] == 'DELETE' and row['path'] == path
                   for row in provider.journal.data['operations']):
            raise RuntimeError('Original Coordinator disappeared without a journaled deletion') from None
    else:
        if old['properties']['name'] != state['old_name'] or old['properties']['type'] != 'VCPU':
            raise RuntimeError('Original server identity changed; refusing deletion')
        mutation(provider, 'DELETE', path)
    state['phase'] = 'old_deleted'; save(state)
    print('Original vCPU Coordinator deleted after verified handover.', flush=True)


def cleanup_volume(state, provider):
    if state['phase'] != 'old_deleted':
        return
    path = '/datacenters/' + cloud.DC + '/volumes/' + state['old_volume']
    try:
        volume = provider.get(path)
    except RuntimeError as error:
        if 'HTTP 404' not in str(error):
            raise
    else:
        if volume['id'] != state['old_volume']:
            raise RuntimeError('Original Coordinator volume identity changed')
        for row in provider.inventory(cloud.DC)['servers']:
            server = cloud.server(row['id'])
            if any(item['id'] == state['old_volume']
                   for item in server['entities']['volumes']['items']):
                raise RuntimeError('Original volume is still attached to a server')
        mutation(provider, 'DELETE', path)
    groups = cloud.server(cloud.CUBE)['entities']['securitygroups']['items']
    worker_group = next(row for row in groups if row['properties']['name'] == 'ark-workers')
    path = '/datacenters/' + cloud.DC + '/securitygroups/' + worker_group['id'] + '/rules'
    for name, port in (('coordinator-to-cubes', 8080), ('ssh-from-coordinator', 22)):
        rules = provider.get(path + '?depth=1')['items']
        matches = [row for row in rules if row['properties'].get('name') == name]
        if matches:
            if len(matches) != 1 or matches[0]['properties'].get('sourceIp') != state['old_private'] or matches[0]['properties'].get('portRangeStart') != port:
                raise RuntimeError('Old Coordinator worker ingress rule changed')
            mutation(provider, 'DELETE', path + '/' + matches[0]['id'])
    state['phase'] = 'complete'; save(state)
    print('Old Coordinator boot volume cleaned up.', flush=True)


def gpu_ssh_access(state, profile, retire_old=False):
    region = profile['gpu_region']
    group = profile['gpu_security_group_id']
    def aws(*arguments):
        result = subprocess.run(['aws', 'ec2', *arguments, '--region', region],
                                capture_output=True, text=True, timeout=60)
        if result.returncode:
            raise RuntimeError('AWS security-group operation failed: ' + result.stderr[-500:])
        return result.stdout
    details = json.loads(aws('describe-security-groups', '--group-ids', group, '--output', 'json'))['SecurityGroups']
    if len(details) != 1 or details[0]['GroupName'] != 'ark-l3-wireguard':
        raise RuntimeError('Unexpected AWS GPU security group')
    ingress = [row for row in details[0]['IpPermissions'] if row.get('IpProtocol') == 'tcp'
               and row.get('FromPort') == 22 and row.get('ToPort') == 22]
    if len(ingress) != 1:
        raise RuntimeError('Unexpected AWS GPU SSH ingress rules')
    sources = {row['CidrIp'] for row in ingress[0]['IpRanges']}
    old = state['old_public'] + '/32'
    new = state['new_public'] + '/32'
    if not sources <= {old, new}:
        raise RuntimeError('AWS GPU SSH ingress has an unexpected source')
    if new not in sources:
        aws('authorize-security-group-ingress', '--group-id', group,
            '--protocol', 'tcp', '--port', '22', '--cidr', new)
    previous = cloud.PROFILE
    try:
        cloud.configure(dict(profile, coordinator_server_id=state['new_id']))
        cloud.gpu_remote('print("GPU SSH through new Coordinator verified")', timeout=30)
    finally:
        cloud.configure(previous)
    state['gpu_ssh_verified'] = True; save(state)
    if retire_old and old in sources:
        aws('revoke-security-group-ingress', '--group-id', group,
            '--protocol', 'tcp', '--port', '22', '--cidr', old)
    if retire_old:
        state['gpu_ssh_updated'] = True; save(state)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('plan', 'apply'))
    parser.add_argument('--config', type=Path, required=True)
    args = parser.parse_args()
    profile = json.loads(args.config.read_text())
    profile['token_file'] = str(roundtrip.resolve_path(profile.get('token_file', '.private/ionos-api-token.txt')))
    profile['ssh_public_key_file'] = str(roundtrip.resolve_path(profile['ssh_public_key_file']))
    profile['origin_ca_file'] = str(roundtrip.resolve_path(profile['origin_ca_file']))
    if args.command == 'apply' and not all(profile.get(key) for key in ('gpu_region', 'gpu_security_group_id')):
        raise ValueError('Migration profile requires gpu_region and gpu_security_group_id')
    cloud.configure(profile)
    if args.command == 'plan':
        print(json.dumps({'read_only': True, 'replacement': NAME,
                          'template': 'Basic Cube S', 'baseline': snapshot(profile)}, indent=2))
        return
    provider = api()
    provider.journal.reconcile(provider)
    if not STATE.exists():
        state = snapshot(profile)
        state['phase'] = 'planned'; save(state)
    else:
        state = load()
    if cloud.COORDINATOR not in (state['old_id'], state.get('new_id')):
        raise RuntimeError('Profile Coordinator differs from migration journal')
    if state['phase'] in ('planned', 'creating'):
        create(state, provider, profile)
    attach_access(state, provider, profile)
    if state['phase'] in ('network_ready', 'installed', 'starting', 'verified', 'routed', 'new_only'):
        ensure_worker_access(state, provider)
    install(state)
    start(state)
    if state['phase'] == 'verified':
        state['l3_canary'] = l3_canary(state); save(state)
    if state['phase'] in ('verified', 'routed', 'new_only') and not state.get('gpu_ssh_verified'):
        gpu_ssh_access(state, profile)
    route(state, provider, profile)
    finalize(state, provider, profile)
    finish(state, provider, profile)
    cleanup_volume(state, provider)
    if state['phase'] == 'complete' and not state.get('gpu_ssh_updated'):
        gpu_ssh_access(state, profile, retire_old=True)
    print(json.dumps({'phase': state['phase'], 'coordinator_cube': state['new_id'],
                      'worker_cubes': 4}), flush=True)


if __name__ == '__main__':
    try:
        main()
    except (OSError, RuntimeError, ValueError, KeyError, TypeError,
            subprocess.TimeoutExpired) as error:
        raise SystemExit(str(error))
