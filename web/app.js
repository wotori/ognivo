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
async function refresh(){
  const status=await api("status"),cfg=await api("config");
  const facts=el("facts");facts.replaceChildren();
  for(const [key,val] of Object.entries({"Серийный номер":status.serial,"Прошивка":status.fw_version,"Слот":status.active_slot,"Relay":status.link,"Время":status.time_quality,"Ревизия":cfg.active_revision})){
    entries(facts,"dt",[key]);entries(facts,"dd",[val]);
  }
  el("ports").replaceChildren();
  for(const [port,v] of Object.entries(status.ports)){const row=document.createElement("tr");entries(row,"td",[port,v.state,v.rx_bytes,v.tx_bytes,v.timeouts]);el("ports").append(row);}
  revision=cfg.active_revision;el("conf").value=JSON.stringify(cfg.active_config,null,2);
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
