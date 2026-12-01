"use strict";
const el = id => document.getElementById(id);
let session, revision, reportedRevision, release;
let trial, lastTrial, trialTimer, configRead, activeEthernet;
let trialBusy = false, trialOffline = false;
let confirmedConfig = null, previousDraft = null, configFileRead = 0;
function notice(text) { el("notice").textContent = text; }
async function api(path, method="GET", body, extra={}, signal) {
  const requestSession=session;
  const headers={...extra};
  if (session && method!=="GET") headers["X-CSRF-Token"]=session.csrf_token;
  if (body!==undefined && !(body instanceof Blob)) { headers["Content-Type"]="application/json"; body=JSON.stringify(body); }
  const res=await fetch("/api/v1/"+path,{method,headers,body,signal,cache:"no-store"});
  if (!res.ok) {
    const problem=await res.json().catch(()=>({}));
    if(res.status===401&&session===requestSession) screen(null);
    const reason={
      config_too_large:"Конфигурация превышает лимит 8 КиБ в компактном JSON.",
      unsupported_policy:"Проверьте режим транспорта и адреса relay в заводском профиле."
    }[problem.code]||problem.code;
    throw Object.assign(Error(reason||"HTTP "+res.status),{status:res.status});
  }
  return res.status===204?null:res.json();
}
function handler(node,event,action) {node.addEventListener(event,async e=>{e.preventDefault();notice("");try{await action(e);}catch(err){notice(err.message);}});}
function screen(next) {
  session=next;el("auth").hidden=!!next;el("change").hidden=!next?.password_change_required;
  el("dashboard").hidden=!next||next.password_change_required;el("logout").hidden=!next;
  if(!next){
    clearTimeout(trialTimer);
    configRead?.controller.abort();
    configRead=null;
    el("conf").value="";trial=null;lastTrial=null;reportedRevision=null;activeEthernet=null;trialBusy=false;trialOffline=false;
    confirmedConfig=null;
    clearConfigImport();
    showOta(null);
    showEnrollment(null);
    el("enrollmentForm").reset();
  }
  showTrial();
}
function entries(element,tag,values){for(const value of values){const n=document.createElement(tag);n.textContent=value;element.append(n);}}
function editField(parent,title,id,values) {
  const label=document.createElement("label"); label.textContent=title;
  const field=document.createElement(values?"select":"input"); field.id=id;
  if(values) for(const value of values) field.add(new Option(String(value),String(value)));
  else {field.type="number";field.min=300;field.max=230400;field.required=true;}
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
const words=value=>value.split(/[,\n]+/).map(s=>s.trim()).filter(Boolean);
const profiles=[];
const maxProfiles=8;
function showConnectionForms(count) {
  while(profiles.length<Math.min(maxProfiles,count)) {
    const index=profiles.length+1;
    const group=el("connectionTemplate").content.firstElementChild.cloneNode(true);
    group.querySelector("legend").textContent="Подключение "+index;
    group.id="connection"+index;
    drawProfile(group);
    profiles.push(group);
    el("connectionForms").append(group);
  }
  el("addConnection").hidden=profiles.length>=maxProfiles;
}
const fields=group=>Object.fromEntries(Array.from(group.querySelectorAll("[name]"),field=>[field.name,field]));
function decodeSerialPreamble(hex) {
  if(typeof hex!=="string"||hex.length!==72||!/^[0-9a-f]{40}0{32}$/i.test(hex)) return null;
  const bytes=Uint8Array.from([0,2,4,6],offset=>parseInt(hex.slice(offset,offset+2),16));
  const serial=new DataView(bytes.buffer).getUint32(0,true);
  return serial ? {serial,customId:hex.slice(8,40)} : null;
}
function encodeSerialPreamble(serial,customId) {
  const bytes=new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0,serial,true);
  return Array.from(bytes,byte=>byte.toString(16).padStart(2,"0")).join("")+customId+"0".repeat(32);
}
function showProfile(group,f) {
  const active=!!f.transport.value, modbus=f.protocol.value==="modbus_tcp", source=f.protocol.value==="raw";
  if(modbus) f.port.value="rs485";
  for(const [name,show] of Object.entries({options:active,client:active&&f.transport.value==="client",
      server:active&&f.transport.value==="server",raw:active&&!modbus,modbus:active&&modbus,
      "raw-source":active&&source,monitor:active&&f.protocol.value==="raw_monitor",
      serial:active&&source&&f.serial.checked,
      hex:active&&!modbus&&f.identityMode.value==="hex",
      "serial-hex":active&&!modbus&&f.identityMode.value==="serial_hex",
      ack:active&&!modbus&&!!f.identityMode.value})) {
    const pane=group.querySelector("[data-"+name+"]");
    pane.hidden=!show;
    if(name!=="options") pane.querySelectorAll("input, textarea, select").forEach(field=>field.disabled=!show);
  }
  f.port.disabled=!active||modbus;
}
function scheduleText(profile) {
  const time=minute=>String(Math.floor(minute/60)).padStart(2,"0")+":"+String(minute%60).padStart(2,"0");
  return profile?.utc_windows?.length
    ? profile.utc_windows.map(window=>time(window.start_minute)+"–"+time(window.end_minute)).join(", ")
    : (profile?.utc_hours||[]).join(", ");
}
function readSchedule(value) {
  const entries=words(value);
  if(!entries.length) return {};
  if(!value.includes(":")) {
    if(entries.some(hour=>!/^\d{1,2}$/.test(hour)||Number(hour)>23)) throw new Error("Укажите целые часы UTC от 0 до 23.");
    return {utc_hours:entries.map(Number)};
  }
  return {utc_windows:entries.map(entry=>{
    const match=/^(\d{2}):([0-5]\d)\s*[-–]\s*(\d{2}):([0-5]\d)$/.exec(entry);
    if(!match) throw new Error("Укажите интервалы в формате ЧЧ:ММ–ЧЧ:ММ.");
    const start=Number(match[1])*60+Number(match[2]),end=Number(match[3])*60+Number(match[4]);
    if(start>=1440||end>1440||start===end) throw new Error("Проверьте время начала и конца. 24:00 доступно для конца интервала.");
    return {start_minute:start,end_minute:end};
  })};
}
function drawProfile(group,c) {
  const f=fields(group),t=c?.transport;
  f.transport.value=t?.mode||"";
  f.enabled.checked=c?.enabled??true;
  f.protocol.value=c?.protocol||"raw";f.port.value=c?.port||"rs232";
  f.network.value=t?.network||"ethernet";
  f.addresses.value=(t?.addresses||[]).map(a=>a.host+":"+a.port).join("\n");
  f.tcpPort.value=t?.tcp_port??"";f.sources.value=(t?.allowed_sources||[]).join(", ");
  f.utcHours.value=scheduleText(c);
  f.utcHours.setCustomValidity("");
  f.idleMs.value=c?.frame?.idle_ms??150;f.maxBytes.value=c?.frame?.max_bytes??256;
  f.maxWaitMs.value=c?.frame?.max_wait_ms??"";f.delimiterHex.value=c?.frame?.delimiter_hex??"";
  f.serial.checked=!!c?.serial;
  for(const direction of ["rx","tx"]) {
    const format=c?.serial?.[direction];
    f[direction+"Baud"].value=format?.baud_rate??9600;
    f[direction+"Bits"].value=format?.data_bits??8;
    f[direction+"Parity"].value=format?.parity??"none";
    f[direction+"Stop"].value=format?.stop_bits??1;
  }
  const preamble=decodeSerialPreamble(c?.identification_hex);
  f.identityMode.value=preamble?"serial_hex":c?.identification_hex?"hex":"";
  f.identification.value=c?.identification_hex||"";
  f.identitySerial.value=preamble?.serial??"";
  f.identityCustomId.value=preamble?.customId||"";
  f.ackHex.value=c?.identification_ack?.expected_hex??"";
  f.ackTimeout.value=c?.identification_ack?.timeout_ms??1000;
  showProfile(group,f);
}
function readProfile(group) {
  const f=fields(group);
  showProfile(group,f);
  const mode=f.transport.value;
  if(!mode) return null;
  const c={enabled:f.enabled.checked,port:f.port.value,protocol:f.protocol.value,transport:{mode}};
  if(mode==="server") {
    c.transport.tcp_port=Number(f.tcpPort.value);
    c.transport.allowed_sources=words(f.sources.value);
  } else {
    if(f.network.value!=="ethernet") c.transport.network=f.network.value;
    c.transport.addresses=words(f.addresses.value).map(value=>{
      const [host,port,extra]=value.split(":");
      return {host,port:extra===undefined?Number(port):0};
    });
  }
  try {
    Object.assign(c,readSchedule(f.utcHours.value));
    f.utcHours.setCustomValidity("");
  } catch(error) {
    f.utcHours.setCustomValidity(error.message);
    throw error;
  }
  if(c.protocol==="raw") {
    if(f.serial.checked) {
      const format=direction=>({baud_rate:Number(f[direction+"Baud"].value),data_bits:Number(f[direction+"Bits"].value),
        parity:f[direction+"Parity"].value,stop_bits:Number(f[direction+"Stop"].value)});
      c.serial={rx:format("rx"),tx:format("tx")};
    }
    c.frame={idle_ms:Number(f.idleMs.value),max_bytes:Number(f.maxBytes.value)};
    if(f.maxWaitMs.value) c.frame.max_wait_ms=Number(f.maxWaitMs.value);
    if(f.delimiterHex.value) c.frame.delimiter_hex=f.delimiterHex.value;
  }
  if(c.protocol!=="modbus_tcp") {
    if(f.identityMode.value==="hex") c.identification_hex=f.identification.value.trim();
    if(f.identityMode.value==="serial_hex") {
      if(!f.identitySerial.checkValidity()||!f.identityCustomId.checkValidity()) {
        throw new Error("Укажите серийный номер и идентификатор из 32 HEX-символов.");
      }
      c.identification_hex=encodeSerialPreamble(f.identitySerial.valueAsNumber,f.identityCustomId.value);
    }
    if(f.identityMode.value&&f.ackHex.value) c.identification_ack={
      expected_hex:f.ackHex.value,timeout_ms:Number(f.ackTimeout.value)
    };
  }
  return c;
}
showConnectionForms(3);
el("addConnection").addEventListener("click",()=>showConnectionForms(profiles.length+1));
function drawSettings(c) {
  const net=c.network.ethernet;
  el("netmode").value=net.mode;el("staticip").hidden=net.mode!=="static";
  el("ip").value=net.address||"";el("prefix").value=net.prefix_length||24;el("gw").value=net.gateway||"";el("dns").value=(net.dns||[]).join(", ");
  el("vpnPolicy").hidden=c.relay.policy!=="vpn_required";
  el("primary").value=c.relay.endpoints[0];el("secondary").value=c.relay.endpoints[1]||"";
  el("relayBackups").value=c.relay.endpoints.slice(2).join("\n");
  el("sht30interval").value=c.sht30_interval_seconds??10;
  el("relayIdentification").value=c.relay.identification_hex||"";
  el("relayChunk").value=c.relay.serial_chunk_bytes??"";
  showConnectionForms(c.connections?.length??0);
  profiles.forEach((group,index)=>drawProfile(group,c.connections?.[index]));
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
  c.network.ethernet=net;
  const interval=Number(el("sht30interval").value);
  if(interval===10) delete c.sht30_interval_seconds;else c.sht30_interval_seconds=interval;
  c.relay.endpoints=[el("primary").value.trim(),el("secondary").value.trim(),...words(el("relayBackups").value)].filter(Boolean);
  const identity=el("relayIdentification").value.trim(),chunk=el("relayChunk").value;
  if(identity) c.relay.identification_hex=identity;else delete c.relay.identification_hex;
  if(chunk) c.relay.serial_chunk_bytes=Number(chunk);else delete c.relay.serial_chunk_bytes;
  const connections=profiles.map(readProfile).filter(Boolean);
  if(connections.length) c.connections=connections;else delete c.connections;
  for(const port of ["rs232","rs485"])for(const key of ["mode","baud_rate","data_bits","parity","stop_bits"]) {
    const v=el(port+"_"+key).value;c.ports[port][key]=["mode","parity"].includes(key)?v:Number(v);
  }
  el("conf").value=JSON.stringify(c,null,2);
}
el("configure").addEventListener("input",event=>{
  configFileRead++;
  if(event.target===el("conf")) {
    if(previousDraft===null) {try{drawSettings(JSON.parse(el("conf").value));}catch{}}
    return;
  }
  el("staticip").hidden=el("netmode").value!=="static";
  try{updateJson();}catch(e){notice(e.message);}
});
handler(el("events"),"click",async()=>{const events=await api("diagnostics");el("eventlog").textContent=events.map(e=>(e.previous_boot?"Прошлая загрузка · ":"")+Math.floor(e.monotonic_ms/1000)+" с · "+e.level+" · "+e.code).join("\n")||"Журнал пуст";});
function downloadJson(data, filename) {
  const blob = new Blob([JSON.stringify(data, null, 2)], {type: "application/json"});
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
handler(el("supportReport"), "click", async () => {
  downloadJson(await api("diagnostics/report"), "ognivo-diagnostics.json");
});
const isObject = value => value && typeof value==="object" && !Array.isArray(value);
function parseConfig(text) {
  let config;
  try {
    config = JSON.parse(text);
  } catch {
    throw new Error("Проверьте синтаксис JSON-файла.");
  }
  if(config?.schema_version!==1 || !isObject(config.network?.ethernet) || !isObject(config.relay)
    || !isObject(config.ports?.rs232) || !isObject(config.ports?.rs485)) {
    throw new Error("Нужна полная конфигурация Ognivo с версией схемы 1.");
  }
  if(new TextEncoder().encode(JSON.stringify(config)).length>8*1024) {
    throw new Error("Конфигурация превышает 8 КиБ в компактном JSON.");
  }
  return config;
}
function clearConfigImport(restore=false) {
  configFileRead++;
  if(restore && previousDraft!==null) el("conf").value=previousDraft;
  previousDraft=null;
  el("settingsFields").hidden=false;
  el("settingsFields").disabled=false;
  el("importStatus").hidden=true;
  el("discardConfigImport").hidden=true;
}

handler(el("downloadConfig"), "click", async () => {
  if(session?.role==="admin" && confirmedConfig) {
    downloadJson(confirmedConfig, `ognivo-config-r${reportedRevision}.json`);
  }
});
handler(el("importConfig"), "change", async event => {
  const input=event.target;
  const file=input.files[0];
  input.value="";
  if(input.disabled || !file) return;
  const read=++configFileRead;
  try {
    if(file.size>64*1024) throw new Error("JSON-файл должен занимать до 64 КиБ.");
    const config=parseConfig(await file.text());
    if(read!==configFileRead || input.disabled) return;
    previousDraft??=el("conf").value;
    el("conf").value=JSON.stringify(config,null,2);
    el("settingsFields").hidden=true;
    el("settingsFields").disabled=true;
    el("advanced").open=true;
    el("importStatus").hidden=false;
    el("discardConfigImport").hidden=false;
    el("conf").focus();
  } catch (error) {
    if(read===configFileRead && !input.disabled) throw error;
  }
});
handler(el("discardConfigImport"), "click", async () => clearConfigImport(true));

const configSubmit=el("configure").querySelector('button[type="submit"]');
const trialMessages={
  applying:"Устройство применяет пробные настройки.",
  awaiting_confirmation:"Пробные настройки применены. Проверьте связь по актуальному адресу шлюза.",
  reverting:"Устройство восстанавливает прежние настройки.",
  checking:"Устройство приняло запрос. Проверяем результат.",
  legacy:"Идёт проба настроек. Подтвердите связь по актуальному адресу шлюза.",
};
const trialResults={
  succeeded:"Настройки подтверждены.",
  cancelled:"Проба отменена. Прежние настройки восстановлены.",
  rolled_back:"Устройство вернуло прежние настройки.",
  unverified:"Проба завершилась. Обновите страницу, чтобы загрузить действующие настройки.",
};
function reconnectHint(candidate, active){
  if(candidate.mode==="static"&&(active?.mode!=="static"||active.address!==candidate.address))
    return {mode:"static",address:candidate.address};
  if(candidate.mode==="dhcp"&&active?.mode==="static") return {mode:"dhcp"};
  return null;
}
function showTrial(){
  const admin=session?.role==="admin";
  const canChange=admin&&trial&&trial.remaining_seconds!==0&&!trialBusy&&!trialOffline;
  const ready=trial?.state==="awaiting_confirmation";
  const stale=Number.isInteger(reportedRevision)&&revision!==reportedRevision;
  configSubmit.hidden=!admin;
  configSubmit.disabled=trialBusy||!!trial||stale;
  el("addConnection").disabled=!admin||configSubmit.disabled;
  el("configFiles").hidden=!admin||!confirmedConfig;
  el("importConfig").disabled=!admin||!confirmedConfig||configSubmit.disabled;
  el("discardConfigImport").disabled=configSubmit.disabled;
  el("trial").hidden=!trial&&!lastTrial;
  el("confirm").hidden=!admin||!trial;
  el("confirm").disabled=!canChange||!ready;
  el("cancel").hidden=!admin||!trial;
  el("cancel").disabled=!canChange||!(trial.state==="applying"||ready);

  let message="";
  if(trial&&trialOffline){
    message="Связь со шлюзом потеряна. Проверяем доступность по текущему HTTPS-адресу.";
  }else if(trial){
    message=trialMessages[trial.legacy?"legacy":trial.state]||trialMessages.checking;
    if(Number.isFinite(trial.remaining_seconds)) message+=" Осталось "+trial.remaining_seconds+" с.";
  }else if(lastTrial){
    message=trialResults[lastTrial.state]||trialResults.unverified;
    if(Number.isInteger(lastTrial.config_revision)) message+=" Активная ревизия "+lastTrial.config_revision+".";
    if(admin&&stale) message+=" Нажмите «Обновить», чтобы загрузить новую ревизию.";
  }
  const reconnect=trial?.ethernet_reconnect;
  if(trial?.state!=="reverting"&&reconnect){
    message+=reconnect.mode==="static"
      ? " IPv4 кандидата "+reconnect.address+"."
      : " Адрес кандидата выдаст DHCP. Найдите его в списке аренд.";
    message+=" Направьте зарегистрированное HTTPS-имя шлюза на этот адрес и откройте страницу по имени.";
  }
  el("trialState").textContent=message;
}
function readConfig(){
  if(configRead) return configRead.promise;
  const controller=new AbortController();
  const timeout=setTimeout(()=>controller.abort(),5000);
  const promise=api("config","GET",undefined,{},controller.signal).finally(()=>{
    clearTimeout(timeout);
    if(configRead?.controller===controller) configRead=null;
  });
  configRead={controller,promise};
  return promise;
}
function queueTrialPoll(delay=1500){
  clearTimeout(trialTimer);
  if(session&&trial&&!trialBusy) trialTimer=setTimeout(pollTrial,delay);
}
function reportTrial(cfg){
  reportedRevision=cfg.active_revision;
  confirmedConfig=cfg.active_config;
  const previous=trial;
  trial=cfg.trial??(cfg.trial_job_id?{
    job_id:cfg.trial_job_id,state:"awaiting_confirmation",legacy:true,
  }:null);
  if(trial?.legacy&&trial.job_id===previous?.job_id) trial.ethernet_reconnect=previous.ethernet_reconnect;
  if(trial) lastTrial=null;
  else if(cfg.last_trial) lastTrial=cfg.last_trial;
  else if(previous&&lastTrial?.job_id!==previous.job_id) lastTrial={job_id:previous.job_id,state:"unverified"};
  trialOffline=false;
  showTrial();
  queueTrialPoll();
}
async function pollTrial(){
  const currentSession=session;
  if(!currentSession||!trial||trialBusy) return;
  try {
    const cfg=await readConfig();
    if(session===currentSession&&!trialBusy) reportTrial(cfg);
  }catch{
    if(session===currentSession&&!trialBusy){
      trialOffline=true;
      showTrial();
      queueTrialPoll();
    }
  }
}
async function changeTrial(write){
  const currentSession=session;
  if(trialBusy||currentSession?.role!=="admin") return;
  trialBusy=true;
  clearTimeout(trialTimer);
  showTrial();
  try {
    await configRead?.promise.catch(()=>{});
    if(session===currentSession) await write(currentSession);
  }catch(error){
    if(session===currentSession&&trial&&!error.status) trialOffline=true;
    throw error;
  }finally{
    if(session===currentSession){
      trialBusy=false;
      showTrial();
      queueTrialPoll(0);
    }
  }
}
async function refresh(){
  const currentSession=session;
  const status=await api("status");
  if(session!==currentSession||trialBusy) return;
  const cfg=await readConfig();
  if(session!==currentSession||trialBusy) return;
  const facts=el("facts");facts.replaceChildren();
  for(const [key,val] of Object.entries({"Серийный номер":status.serial,"Прошивка":status.fw_version,"Слот":status.active_slot,"Relay":status.link,"Время":status.time_quality,"Ревизия":cfg.active_revision})){
    entries(facts,"dt",[key]);entries(facts,"dd",[val]);
  }
  const profileStates={disabled:"Отключено",waiting:"Ожидание",connecting:"Подключение",listening:"Ожидает клиента",online:"Подключено"};
  (status.tcp_connections||[]).forEach((state,index)=>{
    const profile=index+1;
    entries(facts,"dt",["TCP "+profile]);
    const detail=document.createElement("dd");
    const position=status.tcp_client_address_positions?.[index];
    const address=position===1?" · Основной адрес":position?` · Резервный адрес ${position}`:"";
    const uplink=status.tcp_client_uplinks?.[index];
    detail.textContent=(profileStates[state]||state)+address+(uplink==="lte"?" · LTE":uplink==="ethernet"?" · Ethernet":"");
    if(status.tcp_wake_supported && currentSession?.role==="admin" && state!=="disabled") {
      const button=document.createElement("button");
      button.type="button";
      button.textContent="Включить TCP "+profile+" на 2 минуты";
      button.disabled=!!cfg.trial_job_id||status.time_quality!=="trusted";
      handler(button,"click",async()=>{
        button.disabled=true;
        try {
          await api("connections/wake","POST",{profile,config_revision:cfg.active_revision,
            expires_at:new Date(Date.now()+120000).toISOString()});
          await refresh();
          notice("Временное включение TCP "+profile+" запрошено.");
        } finally {
          button.disabled=false;
        }
      });
      detail.append(" ",button);
    }
    facts.append(detail);
  });
  el("ports").replaceChildren();
  for(const [port,v] of Object.entries(status.ports)){const row=document.createElement("tr");entries(row,"td",[port,v.state,v.rx_bytes,v.tx_bytes,v.timeouts]);el("ports").append(row);}
  clearConfigImport();
  revision=cfg.active_revision;activeEthernet=cfg.active_config.network.ethernet;el("conf").value=JSON.stringify(cfg.active_config,null,2);drawSettings(cfg.active_config);
  reportTrial(cfg);
  await otaStatus().catch(err=>{if(session) notice(err.message);});
  if(currentSession?.role==="admin" && session===currentSession){
    const enrollment=await api("enrollment").catch(error=>{if(error.status!==404)throw error;});
    if(session===currentSession) showEnrollment(enrollment);
  }
}
function showEnrollment(enrollment){
  const state=enrollment?.state;
  const visible=session?.role==="admin"&&["required","pending","restart_required"].includes(state);
  el("enrollmentPanel").hidden=!visible;
  if(!visible)return;
  el("enrollmentState").textContent={
    required:"Откройте сервисный режим и введите код, созданный для этого шлюза во Fleet.",
    pending:"Заявка принята. После публикации сертификата отправьте тот же код ещё раз.",
    restart_required:"Клиентский сертификат сохранён. Перезапустите шлюз для подключения."
  }[state];
  el("enrollmentForm").hidden=state==="restart_required";
  el("enrollmentRestart").hidden=state!=="restart_required";
  el("enrollmentSubmit").textContent=state==="pending"?"Проверить сертификат":"Зарегистрировать";
}
async function otaStatus(){
  const currentSession=session;
  const job=await api("firmware/jobs/current");
  if(session===currentSession) showOta(job);
}
function showOta(job){
  release=job?.job_id??null;
  const progress=job?.progress_percent===undefined?null:job.progress_percent+"%";
  const fields=[job?.state,progress,job?.applied_version,job?.reason];
  el("otaState").textContent=fields.filter(Boolean).join(" · ");
  el("activate").hidden=job?.state!=="staged"||session?.role!=="admin";
}
const key=()=>({"Idempotency-Key":crypto.randomUUID()});
handler(el("login"),"submit",async()=>{const f=el("login");screen(await api("session","POST",Object.fromEntries(new FormData(f))));f.password.value="";if(!session.password_change_required)await refresh();});
handler(el("logout"),"click",async()=>{await api("session","DELETE");screen(null);});
handler(el("newpass"),"submit",async()=>{const f=el("newpass");await api("admin/password","PUT",{password:f.password.value});f.reset();screen(null);notice("Пароль сохранён. Войдите снова.");});
handler(el("refresh"),"click",refresh);
handler(el("clock"),"click",async()=>{await api("time","PUT",{utc:new Date().toISOString().replace(/\.\d{3}Z$/,"Z")});await refresh();});
handler(el("enrollmentForm"),"submit",async()=>{
  const currentSession=session;
  const form=el("enrollmentForm");
  const data=await api("enrollment","POST",{claim_token:form.claim_token.value});
  if(session!==currentSession)return;
  showEnrollment(data);
  if(data.state==="restart_required")form.reset();
});
handler(el("enrollmentRestart"),"click",async()=>{
  await api("enrollment/restart","POST");screen(null);
  notice("Шлюз перезапускается. После запуска подключитесь снова.");
});
handler(el("configure"),"submit",async()=>{
  if(configSubmit.disabled) return;
  configFileRead++;
  const config=parseConfig(el("conf").value);
  const ethernet_reconnect=reconnectHint(config.network.ethernet,activeEthernet);
  const headers={...key(),"If-Match":'"'+revision+'"'};
  await changeTrial(async currentSession=>{
    try {
      const job=await api("config/trials","POST",{config},headers);
      if(session===currentSession) trial={job_id:job.job_id,state:"applying",ethernet_reconnect};
    }catch(error){
      if(session===currentSession&&!error.status){
        trial={job_id:headers["Idempotency-Key"],state:"checking",ethernet_reconnect};
        trialOffline=true;
      }
      throw error;
    }
  });
});
for(const [id,method,suffix] of [["confirm","POST","/confirm"],["cancel","DELETE",""]]){
  handler(el(id),"click",async()=>{
    if(el(id).disabled||!trial) return;
    const active=trial;
    await changeTrial(async currentSession=>{
      const job=await api("config/trials/"+active.job_id+suffix,method,undefined,key());
      if(session!==currentSession) return;
      trial={job_id:active.job_id,state:"checking"};
      if(active.legacy&&id==="confirm"&&job?.state==="succeeded") lastTrial=job;
    });
  });
}
handler(el("firmware"),"submit",async()=>{
  const data=new FormData(el("firmware"));const app=data.get("image");if(app.size<1||app.size>4194304)throw Error("Размер приложения должен быть от 1 байта до 4 МиБ");
  const job=await api("firmware/jobs","POST",{manifest_jws:(await data.get("manifest").text()).trim()},key());
  showOta(job);
  el("otaState").textContent="Идёт запись в резервный слот…";
  showOta(await api("firmware/jobs/"+job.job_id+"/image","PUT",app,{"Content-Type":"application/octet-stream"}));
});
handler(el("activate"),"click",async()=>{
  if(!release||session?.role!=="admin"||!window.confirm("Перезагрузить шлюз с новой прошивкой?"))return;
  showOta(await api("firmware/jobs/"+release+"/activate","POST",undefined,key()));
  el("otaState").textContent="Шлюз перезагружается";
});
(async()=>{try{screen(await api("session"));if(!session.password_change_required)await refresh();}catch(e){screen(null);}})();
