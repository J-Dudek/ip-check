import { analyse } from './ip-utils.js'
const $=s=>document.querySelector(s);
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

/* ---------- Sources distantes ---------- */
async function get(url,ms=9000){const c=new AbortController(),t=setTimeout(()=>c.abort(),ms),t0=performance.now();
  try{const r=await fetch(url,{signal:c.signal,headers:{Accept:'application/json, application/rdap+json'}});const txt=await r.text();let data;try{data=JSON.parse(txt)}catch{data=txt}
    return {ok:r.ok,http_status:r.status,ms:Math.round(performance.now()-t0),url,data}}
  catch(e){return {ok:false,ms:Math.round(performance.now()-t0),url,error:e.name==='AbortError'?'timeout':(e.message||'erreur réseau (CORS ou bloqueur ?)')}}
  finally{clearTimeout(t)}}
const RS='&sourceapp=ip-check';
const SOURCES=[
  ['ipwho.is','Géoloc, FAI, ASN, fuseau',ip=>get(`https://ipwho.is/${ip}`)],
  ['ipapi.co','Géoloc, devise, langues',ip=>get(`https://ipapi.co/${ip}/json/`)],
  ['ipinfo.io','Géoloc, org, hostname',ip=>get(`https://ipinfo.io/${ip}/json`)],
  ['rdap','Whois officiel (RIR)',ip=>get(`https://rdap.org/ip/${ip}`)],
  ['reverse_dns','PTR via Google DNS',(ip,a)=>get(`https://dns.google/resolve?name=${a.reverse_pointer}&type=PTR`)],
  ['shodan_internetdb','Ports ouverts, CVE, tags',ip=>get(`https://internetdb.shodan.io/${ip}`)],
  ['ripestat_prefix','Préfixe annoncé + ASN',ip=>get(`https://stat.ripe.net/data/prefix-overview/data.json?resource=${ip}${RS}`)],
  ['ripestat_abuse','Contact abuse',ip=>get(`https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=${ip}${RS}`)],
  ['ripestat_rir','Pays d\'allocation RIR',ip=>get(`https://stat.ripe.net/data/rir-stats-country/data.json?resource=${ip}${RS}`)],
  ['dnsbl','Listes noires spam (IPv4)',async(ip,a)=>{if(a.version!==4)return {ok:true,skipped:'IPv4 uniquement'};
    const base=a.reverse_pointer.replace('.in-addr.arpa',''),lists=['bl.spamcop.net','dnsbl-1.uceprotect.net','psbl.surriel.com'];
    const r=await Promise.all(lists.map(async l=>{const x=await get(`https://dns.google/resolve?name=${base}.${l}&type=A`);
      return {list:l,listed:!!(x.data&&x.data.Answer&&x.data.Answer.length),answer:x.data&&x.data.Answer?x.data.Answer.map(z=>z.data):[],error:x.error}}));
    return {ok:true,data:r}}]];

function pick(o,path){return path.split('.').reduce((a,k)=>a==null?a:a[k],o)}
function first(...v){return v.find(x=>x!==undefined&&x!==null&&x!=='')}
function summarise(res,a){const d=k=>(res[k]&&res[k].ok&&res[k].data&&typeof res[k].data==='object'&&res[k].data)||{};
  const ia=d('ip-api.com'),abd=pick(d('abuseipdb'),'data')||{},pc=d('proxycheck.io')[a.canonical]||{},gn=d('greynoise'),vt=d('virustotal'),qs=d('ipqualityscore'),tor=d('tor_exit');
  const w=d('ipwho.is'),p=d('ipapi.co'),i=d('ipinfo.io'),sh=d('shodan_internetdb'),pf=d('ripestat_prefix'),ab=d('ripestat_abuse'),rr=d('ripestat_rir'),rd=d('rdap'),rv=d('reverse_dns');
  const asn=first(pick(pf,'data.asns.0.asn'),pick(w,'connection.asn'),p.asn&&String(p.asn).replace('AS',''));
  return {ip:a.canonical,version:'IPv'+a.version,public:a.is_public,
    country:first(w.country,p.country_name,i.country),country_code:first(w.country_code,p.country_code,i.country),
    region:first(w.region,p.region,i.region),city:first(w.city,p.city,i.city),postal:first(w.postal,p.postal,i.postal),
    latitude:first(w.latitude,p.latitude,i.loc&&+i.loc.split(',')[0]),longitude:first(w.longitude,p.longitude,i.loc&&+i.loc.split(',')[1]),
    timezone:first(pick(w,'timezone.id'),p.timezone,i.timezone),
    isp:first(pick(w,'connection.isp'),p.org),organisation:first(pick(w,'connection.org'),i.org,rd.name),
    asn:asn?'AS'+asn:undefined,as_holder:first(pick(pf,'data.asns.0.holder'),p.org),announced_prefix:pick(pf,'data.resource'),
    rir_network:first(rd.handle,rd.name),rir_country:pick(rr,'data.located_resources.0.location'),
    abuse_contacts:pick(ab,'data.abuse_contacts'),
    ptr:rv.Answer?rv.Answer.map(x=>x.data.replace(/\.$/,'')):first(rv.ptr&&rv.ptr.length?rv.ptr:undefined,i.hostname,ia.reverse||undefined,sh.hostnames),
    usage_type:abd.usageType,mobile:ia.mobile,
    open_ports:sh.ports,vulns:sh.vulns,tags:sh.tags,
    blacklisted:Array.isArray(res.dnsbl&&res.dnsbl.data)?res.dnsbl.data.filter(x=>x.listed).map(x=>x.list):undefined,
    threat:clean({tor_exit:first(tor.is_tor_exit,abd.isTor,qs.tor),vpn:first(qs.vpn,pc.type==='VPN'?true:undefined),
      proxy:first(pc.proxy&&pc.proxy==='yes',qs.proxy,ia.proxy),hosting_datacenter:ia.hosting,
      abuseipdb_score:abd.abuseConfidenceScore,abuseipdb_reports:abd.totalReports,proxycheck_risk:pc.risk,
      ipqs_fraud_score:qs.fraud_score,greynoise:gn.classification?`${gn.classification}${gn.name&&gn.name!=='unknown'?' ('+gn.name+')':''}`:undefined,
      greynoise_noise:gn.noise,greynoise_riot:gn.riot,
      virustotal_malicious:pick(vt,'last_analysis_stats.malicious'),virustotal_suspicious:pick(vt,'last_analysis_stats.suspicious'),virustotal_reputation:vt.reputation})}}
function clean(o){const r={};for(const k in o)if(o[k]!==undefined&&o[k]!==null&&o[k]!=='')r[k]=o[k];return Object.keys(r).length?r:undefined}

/* ---------- Rendu ---------- */
let last=null;
function hl(json){return esc(json).replace(/(&quot;(?:\\.|[^&]|&(?!quot;))*?&quot;)(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d+)?(?:e[+-]?\d+)?/gi,(m,s,colon,lit)=>s?`<span class="${colon?'k':'str'}">${s}</span>${colon||''}`:lit?`<span class="lit">${m}</span>`:`<span class="num">${m}</span>`)}
function show(obj){last=obj;$('#out').innerHTML=hl(JSON.stringify(obj,null,2))}
function renderSum(s){const rows=[['IP',s.ip],['Version',s.version],['Publique',s.public?'oui':'non'],['Pays',s.country&&`${s.country} (${s.country_code})`],['Ville',[s.city,s.region].filter(Boolean).join(', ')],['Coordonnées',s.latitude!=null&&`${s.latitude}, ${s.longitude}`],['Fuseau',s.timezone],['FAI',s.isp],['Organisation',s.organisation],['ASN',s.asn&&(s.as_holder?`${s.asn} — ${s.as_holder}`:s.asn)],['Préfixe',s.announced_prefix],['Reverse DNS',[].concat(s.ptr||[]).join(', ')],['Abuse',[].concat(s.abuse_contacts||[]).join(', ')]];
  let h='<dl>'+rows.filter(r=>r[1]).map(([k,v])=>`<dt>${k}</dt><dd>${esc(v)}</dd>`).join('')+'</dl>';
  if(s.threat){const t=s.threat,yn=v=>v===true?'oui':v===false?'non':v,TH={abuseipdb_score:25,abuseipdb_reports:0,proxycheck_risk:33,ipqs_fraud_score:75,virustotal_malicious:0,virustotal_suspicious:0},bad=(k,v)=>k==='greynoise'?/malicious/.test(v):k==='virustotal_reputation'?v<0:typeof v==='number'?v>(TH[k]??1e9):v===true&&k!=='greynoise_riot';
    const L={tor_exit:'Sortie Tor',vpn:'VPN',proxy:'Proxy',hosting_datacenter:'Datacenter',abuseipdb_score:'Score AbuseIPDB',abuseipdb_reports:'Signalements (90 j)',proxycheck_risk:'Risque proxycheck',ipqs_fraud_score:'Score fraude IPQS',greynoise:'GreyNoise',greynoise_noise:'Scanne Internet',greynoise_riot:'Service connu (RIOT)',virustotal_malicious:'VirusTotal malveillant',virustotal_suspicious:'VirusTotal suspect',virustotal_reputation:'Réputation VT'};
    h+='<p class="sub b">Réputation</p><dl class="threat">'+Object.entries(t).map(([k,v])=>`<dt>${esc(L[k]||k)}</dt><dd class="${bad(k,v)?'bad':(v===false||v===0)?'good':''}">${esc(yn(v))}</dd>`).join('')+'</dl>'}
  if(s.open_ports&&s.open_ports.length)h+=`<p class="sub">Ports exposés</p>`+s.open_ports.map(p=>`<span class="tag soft">${esc(p)}</span>`).join('');
  if(s.vulns&&s.vulns.length)h+=`<p class="sub">CVE connues (${s.vulns.length})</p>`+s.vulns.slice(0,20).map(p=>`<span class="tag">${esc(p)}</span>`).join('');
  if(s.blacklisted)h+=`<p class="bl">Listes noires : <b>${s.blacklisted.length?esc(s.blacklisted.join(', ')):'aucune'}</b></p>`;
  $('#sum').innerHTML=h}
function setSrc(name,st,txt,tip){const li=document.querySelector(`[data-src="${CSS.escape(name)}"] .s`);if(li){li.className='s '+st;li.textContent=txt;if(tip)li.title=tip}}
function markSrc(n,r){setSrc(n,r.skipped?'skip':r.ok?'ok':'ko',r.skipped?'n/a':r.ok?(r.ms!=null?r.ms+' ms':'ok'):(r.error||'HTTP '+r.http_status),r.skipped)}
const DESC=Object.fromEntries(SOURCES.map(([n,d])=>[n,d]));Object.assign(DESC,{'ip-api.com':'Géoloc, proxy, hébergeur, mobile',tor_exit:'Liste officielle des sorties Tor',greynoise:'Scanner / bruit Internet',abuseipdb:'Signalements d\'abus',
  'proxycheck.io':'Détection VPN / proxy','ipqualityscore':'Score de fraude, VPN, bot',virustotal:'Réputation multi-antivirus'});
const listSrc=names=>$('#srcs').innerHTML=names.map(n=>`<li data-src="${esc(n)}"><span>${esc(n)} <span class="empty">· ${esc(DESC[n]||'')}</span></span><span class="s wait">…</span></li>`).join('');

/* ---------- Proxy serveur (/api/ip), avec repli navigateur ---------- */
async function viaProxy(ip){const tok=$('#tok').value.trim(),c=new AbortController(),t=setTimeout(()=>c.abort(),30000);
  try{const r=await fetch(`/api/ip?ip=${encodeURIComponent(ip)}${$('#nc').checked?'&nocache=1':''}`,{signal:c.signal,headers:tok?{'x-access-token':tok}:{}});
    const ct=r.headers.get('content-type')||'';if(!ct.includes('json'))return {available:false,reason:'proxy absent (HTTP '+r.status+')'};
    const data=await r.json();if(r.status===401)return {available:true,auth:false,data};
    if(r.status===429)return {available:false,reason:'limite de requêtes du proxy atteinte'};
    if(!r.ok||!data.sources)return {available:false,reason:data.error||'HTTP '+r.status};return {available:true,data}}
  catch(e){return {available:false,reason:e.name==='AbortError'?'proxy trop lent':'proxy injoignable'}}finally{clearTimeout(t)}}

async function resolveHost(h){const out={};for(const t of ['A','AAAA']){const r=await get(`https://dns.google/resolve?name=${encodeURIComponent(h)}&type=${t}`);out[t]=r.data&&r.data.Answer?r.data.Answer.filter(x=>x.type===(t==='A'?1:28)).map(x=>x.data):[]}return out}

async function run(raw){
  raw=raw.trim().replace(/^\[|\]$/g,'').replace(/^https?:\/\//,'').replace(/\/.*$/,'');if(!raw)return;
  $('#go').disabled=true;const t0=new Date();let resolved=null,ip=raw,a=analyse(raw);
  if(!a&&/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(raw)){resolved=await resolveHost(raw);ip=resolved.A[0]||resolved.AAAA[0];a=ip&&analyse(ip)}
  if(!a){show({error:'Entrée invalide : ni une IPv4, ni une IPv6, ni un domaine résolvable.',input:raw});$('#sum').innerHTML='<p class="empty">Entrée non reconnue.</p>';$('#srcs').innerHTML='';$('#go').disabled=false;return}
  const result={query:{input:raw,ip:a.canonical,resolved_from_domain:resolved||undefined,generated_at:t0.toISOString()},summary:null,local_analysis:a,sources:{}};
  listSrc(SOURCES.map(([n])=>n));
  show(result);
  if(!a.is_public){SOURCES.forEach(([n])=>{result.sources[n]={skipped:'adresse non publique'};setSrc(n,'skip','ignorée')});
    result.summary={ip:a.canonical,version:'IPv'+a.version,public:false,note:'Adresse privée/réservée : aucune donnée publique disponible.',ranges:a.special_ranges.map(r=>r.label)};
    renderSum(result.summary);show(result);$('#go').disabled=false;return}
  $('#mode').textContent='Interrogation du proxy serveur…';
  const px=await viaProxy(a.canonical);
  if(px.available&&px.auth===false){result.error='Jeton d\'accès requis ou invalide : renseigne-le dans « Réglages du proxy ».';$('#mode').textContent=result.error;
    $('.opts').open=true;$('#tok').focus();show(result);$('#go').disabled=false;return}
  if(px.available){const d=px.data;result.mode='proxy';result.proxy={cache:d.cache,server_duration_ms:d.duration_ms,region:d.proxy_region,generated_at:d.generated_at};
    result.sources=d.sources;listSrc(Object.keys(d.sources));Object.entries(d.sources).forEach(([n,r])=>markSrc(n,r));
    $('#mode').textContent=`Mode proxy · ${Object.keys(d.sources).length} sources · ${d.cache&&d.cache.hit?'depuis le cache ('+Math.round(d.cache.age_s/60)+' min)':'requêtes fraîches, '+d.duration_ms+' ms'}`;
    result.summary=summarise(result.sources,a);renderSum(result.summary);show(result)}
  else{result.mode='browser';result.proxy_unavailable=px.reason;
    $('#mode').textContent=`Mode navigateur (${px.reason}) · sources sans clé uniquement`;
    await Promise.all(SOURCES.map(async([n,,fn])=>{const r=await fn(a.canonical,a);result.sources[n]=r;markSrc(n,r);
      result.summary=summarise(result.sources,a);renderSum(result.summary);show(result)}))}
  result.query.duration_ms=Date.now()-t0;show(result);$('#go').disabled=false;
  try{localStorage.setItem('ipcheck:last',raw)}catch{}
  history.replaceState(null,'','#'+encodeURIComponent(raw))}

$('#f').addEventListener('submit',e=>{e.preventDefault();run($('#q').value)});
document.querySelectorAll('[data-ex]').forEach(b=>b.addEventListener('click',()=>{$('#q').value=b.dataset.ex;run(b.dataset.ex)}));
$('#me').addEventListener('click',async()=>{const r=await get('https://api64.ipify.org?format=json');if(r.ok){$('#q').value=r.data.ip;run(r.data.ip)}else show({error:'Impossible de récupérer ton IP',detail:r})});
$('#cp').addEventListener('click',async()=>{try{await navigator.clipboard.writeText(JSON.stringify(last,null,2));$('#cp').textContent='Copié ✓'}catch{$('#cp').textContent='Échec'}setTimeout(()=>$('#cp').textContent='Copier',1500)});
$('#dl').addEventListener('click',()=>{if(!last)return;const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([JSON.stringify(last,null,2)],{type:'application/json'}));a.download=`ip-${(last.query&&last.query.ip||'result').replace(/:/g,'_')}.json`;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000)});
let init='';try{init=decodeURIComponent(location.hash.slice(1)).slice(0,253)}catch{}let saved='';try{saved=localStorage.getItem('ipcheck:last')||''}catch{}
// jeton gardé le temps de l'onglet seulement
try{$('#tok').value=sessionStorage.getItem('ipcheck:tok')||''}catch{}
$('#tok').addEventListener('change',()=>{try{sessionStorage.setItem('ipcheck:tok',$('#tok').value.trim())}catch{}});
if(init){$('#q').value=init;run(init)}else $('#q').value=saved;