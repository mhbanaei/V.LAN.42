import sys, types, importlib.util, struct, socket, time
from pathlib import Path
# Lightweight UI/MQTT stubs let us test protocol code without Windows dependencies.
ctk=types.ModuleType('customtkinter')
class Dummy: pass
ctk.CTk=Dummy; ctk.CTkTextbox=Dummy
sys.modules['customtkinter']=ctk
paho=types.ModuleType('paho'); mqttpkg=types.ModuleType('paho.mqtt'); client=types.ModuleType('paho.mqtt.client')
client.CallbackAPIVersion=types.SimpleNamespace(VERSION2=2)
client.Client=lambda *a,**k: None
mqttpkg.client=client; paho.mqtt=mqttpkg
sys.modules.update({'paho':paho,'paho.mqtt':mqttpkg,'paho.mqtt.client':client})
source = Path(__file__).resolve().parents[1] / 'p2plan.py'
spec=importlib.util.spec_from_file_location('p2plan', str(source))
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
logs=[]
n=m.Node('test','room','password',logs.append)
# Authenticated room packet round-trip and malformed packet rejection.
pkt=n.pack(m.T_PUNCH, b'12345678')
t, body=n.unpack(pkt)
assert t==m.T_PUNCH and body==b'12345678'
try: n.unpack(b'bad')
except ValueError: pass
else: raise AssertionError('short packet accepted')
# Valid STUN XOR-MAPPED-ADDRESS response.
tx=b'0123456789ab'; n.stun_transactions[tx]=('203.0.113.1',time.time()); n.stun_seen=set()
ip=socket.inet_aton('198.51.100.22'); port=54321
xport=port ^ 0x2112
xip=bytes(a^b for a,b in zip(ip,b'\x21\x12\xa4\x42'))
attr=struct.pack('!HHBBH',0x0020,8,0,1,xport)+xip
resp=struct.pack('!HHI',0x0101,len(attr),0x2112A442)+tx+attr
n.on_stun(resp,('203.0.113.1',3478))
assert n.pub_ep==('198.51.100.22',54321),n.pub_ep
# Unsolicited transaction must not overwrite endpoint.
n.pub_ep=('192.0.2.1',1234)
n.on_stun(resp,('203.0.113.1',3478))
assert n.pub_ep==('192.0.2.1',1234)
# Bad source address must not be trusted.
tx2=b'abcdefghijkl'; n.stun_transactions[tx2]=('203.0.113.1',time.time())
resp2=struct.pack('!HHI',0x0101,len(attr),0x2112A442)+tx2+attr
n.on_stun(resp2,('203.0.113.99',3478))
assert n.pub_ep==('192.0.2.1',1234)
print('PASS: packet authentication, malformed packet guard, STUN transaction/source validation')
