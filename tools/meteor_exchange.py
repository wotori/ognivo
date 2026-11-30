"""Адаптер стенда METEOR. Отправляет один разрешённый RTU-запрос чтения через HTTPS relay."""
import base64
import json
import secrets
import struct
import urllib.request
import uuid


def crc16(data):
    crc=0xffff
    for byte in data:
        crc^=byte
        for _ in range(8):
            crc=(crc>>1)^0xa001 if crc&1 else crc>>1
    return crc.to_bytes(2,"little")


def exchange_rtu(base_url,device_id,rtu,token,ssl_context):
    if not base_url.startswith("https://") or len(rtu)!=8 or rtu[0]!=1 or rtu[1] not in (1,2,3,4) or crc16(rtu[:-2])!=rtu[-2:]:
        raise ValueError("invalid RTU read or relay")
    tid=secrets.randbelow(65536)
    payload=struct.pack(">HHH",tid,0,6)+rtu[:-2]
    url=f"{base_url.rstrip('/')}/api/v1/devices/{uuid.UUID(device_id)}/ports/rs485/exchange"
    body=json.dumps({"data_b64":base64.b64encode(payload).decode()}).encode()
    request=urllib.request.Request(url,data=body,headers={"Content-Type":"application/json","Authorization":"Bearer "+token})
    with urllib.request.urlopen(request,context=ssl_context,timeout=15) as response:
        reply=base64.b64decode(json.load(response)["data_b64"],validate=True)
    if len(reply)<9 or reply[:4]!=payload[:4] or int.from_bytes(reply[4:6],"big")!=len(reply)-6 or reply[6]!=rtu[0] or reply[7] not in (rtu[1],rtu[1]|128):
        raise ValueError("unmatched Modbus response")
    return reply[6:]+crc16(reply[6:])
