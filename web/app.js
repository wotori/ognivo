"use strict";
const el = id => document.getElementById(id);
let session, revision, trial, release, timer;
function notice(text) { el("notice").textContent = text; }
async function api(path, method="GET", body, extra={}) {
  const headers={...extra};
  if (session && method!=="GET") headers["X-CSRF-Token"]=session.csrf_token;
  if (body!==undefined && !(body instanceof Blob)) { headers["Content-Type"]="application/json"; body=JSON.stringify(body); }
  const res=await fetch("/api/v1/"+path,{method,headers,body,cache:"no-store"});
  if (!res.ok) { const p=await res.json().catch(()=>({})); if(res.status===401) screen(null); throw Error(p.code||"HTTP "+res.status); }
  return res.status===204?null:res.json();
}
function handler(node,event,action) {node.addEventListener(event,async e=>{e.preventDefault();notice("");try{await action(e);}catch(err){notice(err.message);}});}
function screen(next) {
  session=next;el("auth").hidden=!!next;el("change").hidden=!next?.password_change_required;
  el("dashboard").hidden=!next||next.password_change_required;el("logout").hidden=!next;
  if(!next){clearInterval(timer);el("conf").value="";trial=null;release=null;}
}
function entries(element,tag,values){for(const value of values){const n=document.createElement(tag);n.textContent=value;element.append(n);}}
function editField(parent,title,id,values) {
  const label=document.createElement("label"); label.textContent=title;
  const field=document.createElement(values?"select":"input"); field.id=id;
  if(values) for(const value of values) field.add(new Option(String(value),String(value)));
  else {field.type="number";field.min=300;field.max=115200;field.required=true;}
  label.append(field);parent.append(label);
}
for(const port of ["rs232","rs485"]) {
  const group=document.createElement("fieldset"), legend=document.createElement("legend");
  legend.textContent=port.toUpperCase();group.append(legend);
  editField(group,"Режим",port+"_mode",port==="rs232"?["raw","disabled"]:["modbus_gateway","raw","disabled"]);
  editField(group,"Скорость, бит/с",port+"_baud_rate");
  editField(group,"Биты данных",port+"_data_bits",[7,8]);
  editField(group,"Чётность",port+"_parity",["none","even","odd"]);
  editField(group,"Стоповые биты",port+"_stop_bits",[1,2]);el("uartForms").append(group);
}
function drawSettings(c) {
  const net=c.network.ethernet;
  el("netmode").value=net.mode;el("staticip").hidden=net.mode!=="static";
  el("ip").value=net.address||"";el("prefix").value=net.prefix_length||24;el("gw").value=net.gateway||"";el("dns").value=(net.dns||[]).join(", ");
  el("primary").value=c.relay.endpoints[0];el("secondary").value=c.relay.endpoints[1]||"";
  for(const [port,conf] of Object.entries(c.ports)) for(const key of ["mode","baud_rate","data_bits","parity","stop_bits"]) el(port+"_"+key).value=conf[key];
}
function updateJson() {
  const c=JSON.parse(el("conf").value);
  const net={mode:el("netmode").value};
  if(net.mode==="static") {
    net.address=el("ip").value.trim();net.prefix_length=Number(el("prefix").value);
    if(el("gw").value.trim()) net.gateway=el("gw").value.trim();
    net.dns=el("dns").value.split(",").map(x=>x.trim()).filter(Boolean);
  }
  c.network.ethernet=net; c.relay.endpoints=[el("primary").value.trim(),el("secondary").value.trim()].filter(Boolean);
  for(const port of ["rs232","rs485"])for(const key of ["mode","baud_rate","data_bits","parity","stop_bits"]) {
    const v=el(port+"_"+key).value;c.ports[port][key]=["mode","parity"].includes(key)?v:Number(v);
  }
  el("conf").value=JSON.stringify(c,null,2);
}
el("configure").addEventListener("input",event=>{
  if(event.target===el("conf")) {try{drawSettings(JSON.parse(el("conf").value));}catch{}return;}
  el("staticip").hidden=el("netmode").value!=="static";
  try{updateJson();}catch(e){notice(e.message);}
});
handler(el("events"),"click",async()=>{const events=await api("diagnostics");el("eventlog").textContent=events.map(e=>Math.floor(e.monotonic_ms/1000)+" с · "+e.level+" · "+e.code).join("\n")||"Журнал пуст";});
async function refresh(){
  const status=await api("status"),cfg=await api("config");
  const facts=el("facts");facts.replaceChildren();
  for(const [key,val] of Object.entries({"Серийный номер":status.serial,"Прошивка":status.fw_version,"Слот":status.active_slot,"Relay":status.link,"Время":status.time_quality,"Ревизия":cfg.active_revision})){
    entries(facts,"dt",[key]);entries(facts,"dd",[val]);
  }
  el("ports").replaceChildren();
  for(const [port,v] of Object.entries(status.ports)){const row=document.createElement("tr");entries(row,"td",[port,v.state,v.rx_bytes,v.tx_bytes,v.timeouts]);el("ports").append(row);}
  revision=cfg.active_revision;el("conf").value=JSON.stringify(cfg.active_config,null,2);drawSettings(cfg.active_config);
  trial=cfg.trial_job_id;el("trial").hidden=!trial;
  if(trial) el("trialState").textContent="Идёт проба настроек. Подтвердите связь по актуальному адресу шлюза.";
  if(release) await otaStatus();
}
async function otaStatus(){
  const job=await api("jobs/"+release);
  el("otaState").textContent=job.state+(job.progress_percent===undefined?"":" · "+job.progress_percent+"%")+(job.reason?" · "+job.reason:"");
  el("activate").hidden=job.state!=="staged";
}
const key=()=>({"Idempotency-Key":crypto.randomUUID()});
handler(el("login"),"submit",async()=>{const f=el("login");screen(await api("session","POST",Object.fromEntries(new FormData(f))));f.password.value="";if(!session.password_change_required)await refresh();});
handler(el("logout"),"click",async()=>{await api("session","DELETE");screen(null);});
handler(el("newpass"),"submit",async()=>{const f=el("newpass");await api("admin/password","PUT",{password:f.password.value});f.reset();screen(null);notice("Пароль сохранён. Войдите снова.");});
handler(el("refresh"),"click",refresh);
handler(el("clock"),"click",async()=>{await api("time","PUT",{utc:new Date().toISOString().replace(/\.\d{3}Z$/,"Z")});await refresh();});
handler(el("configure"),"submit",async()=>{
  const config=JSON.parse(el("conf").value);
  const job=await api("config/trials","POST",{config},{...key(),"If-Match":'"'+revision+'"'});
  trial=job.job_id;el("trial").hidden=false;const until=Date.now()+90000;clearInterval(timer);
  timer=setInterval(()=>{const left=Math.max(0,Math.ceil((until-Date.now())/1000));el("trialState").textContent=left?"До возврата прежних настроек около "+left+" с.":"Уточните состояние кнопкой «Обновить».";if(!left)clearInterval(timer);},500);
});
for(const [id,method,suffix] of [["confirm","POST","/confirm"],["cancel","DELETE",""]])handler(el(id),"click",async()=>{await api("config/trials/"+trial+suffix,method,undefined,key());clearInterval(timer);await refresh();});
handler(el("firmware"),"submit",async()=>{
  const data=new FormData(el("firmware"));const app=data.get("image");if(app.size<1||app.size>4194304)throw Error("Размер приложения должен быть от 1 байта до 4 МиБ");
  const job=await api("firmware/jobs","POST",{manifest_jws:(await data.get("manifest").text()).trim()},key());release=job.job_id;
  el("otaState").textContent="Идёт запись в резервный слот…";
  await api("firmware/jobs/"+release+"/image","PUT",app,{"Content-Type":"application/octet-stream"});await otaStatus();
});
handler(el("activate"),"click",async()=>{if(!window.confirm("Перезагрузить шлюз с новой прошивкой?"))return;await api("firmware/jobs/"+release+"/activate","POST",undefined,key());el("activate").hidden=true;el("otaState").textContent="Шлюз перезагружается";});
(async()=>{try{screen(await api("session"));if(!session.password_change_required)await refresh();}catch(e){screen(null);}})();
