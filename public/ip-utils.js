// Analyse locale d'une adresse IP (aucun appel réseau)
export function parse4(s){const m=s.split('.');if(m.length!==4)return null;let n=0n;for(const p of m){if(!/^\d{1,3}$/.test(p)||+p>255)return null;n=(n<<8n)+BigInt(+p)}return n}
export function parse6(s){s=s.replace(/%.*$/,'');if(!/^[0-9a-f:.]+$/i.test(s)||(s.match(/::/g)||[]).length>1)return null;
  let tail=[];const v4=s.match(/(\d+\.\d+\.\d+\.\d+)$/);if(v4){const n=parse4(v4[1]);if(n===null)return null;tail=[Number(n>>16n),Number(n&0xffffn)].map(x=>x.toString(16));s=s.slice(0,-v4[1].length)+'x';}
  let [a,b]=s.split('::');const A=a?a.split(':'):[],B=b!==undefined&&b!==''?b.split(':'):[];
  const fix=arr=>arr.flatMap(x=>x==='x'?tail:[x]);let L=fix(A),R=fix(B);
  if(b===undefined){if(L.length!==8)return null}else{if(L.length+R.length>7)return null;L=[...L,...Array(8-L.length-R.length).fill('0'),...R]}
  let n=0n;for(const g of L){if(!/^[0-9a-f]{1,4}$/i.test(g))return null;n=(n<<16n)+BigInt('0x'+g)}return n}
const R4=[['0.0.0.0/8','Ce réseau (RFC 1122)'],['10.0.0.0/8','Privé (RFC 1918)'],['100.64.0.0/10','CGNAT partagé (RFC 6598)'],['127.0.0.0/8','Loopback'],['169.254.0.0/16','Link-local (APIPA)'],['172.16.0.0/12','Privé (RFC 1918)'],['192.0.0.0/24','IETF Protocol Assignments'],['192.0.2.0/24','Documentation TEST-NET-1'],['192.88.99.0/24','Relais 6to4 (obsolète)'],['192.168.0.0/16','Privé (RFC 1918)'],['198.18.0.0/15','Benchmark (RFC 2544)'],['198.51.100.0/24','Documentation TEST-NET-2'],['203.0.113.0/24','Documentation TEST-NET-3'],['224.0.0.0/4','Multicast'],['240.0.0.0/4','Réservé (classe E)'],['255.255.255.255/32','Broadcast limité']];
const R6=[['::/128','Non spécifiée'],['::1/128','Loopback'],['::ffff:0:0/96','IPv4 mappée'],['64:ff9b::/96','NAT64'],['100::/64','Discard'],['2001::/32','Teredo'],['2001:db8::/32','Documentation'],['2002::/16','6to4'],['fc00::/7','Unique Local (ULA)'],['fe80::/10','Link-local'],['ff00::/8','Multicast']];
function inRange(n,cidr,bits,parser){const [base,len]=cidr.split('/');const b=parser(base),l=BigInt(len),sh=BigInt(bits)-l;return (n>>sh)===(b>>sh)}
export function analyse(ip){
  let v=4,n=parse4(ip);if(n===null){n=parse6(ip);v=6}if(n===null)return null;
  const bits=v===4?32:128,ranges=(v===4?R4:R6).filter(([c])=>inRange(n,c,bits,v===4?parse4:parse6)).map(([c,l])=>({cidr:c,label:l}));
  let canon,expanded,ptr;
  if(v===4){const o=[24n,16n,8n,0n].map(s=>Number((n>>s)&255n));canon=o.join('.');expanded=canon;ptr=[...o].reverse().join('.')+'.in-addr.arpa';
  }else{const g=[...Array(8)].map((_,i)=>Number((n>>BigInt(112-16*i))&0xffffn).toString(16));expanded=g.map(x=>x.padStart(4,'0')).join(':');
    let best=[-1,0],cur=[-1,0];g.forEach((x,i)=>{if(x==='0'){if(cur[0]<0)cur=[i,0];cur[1]++;if(cur[1]>best[1])best=[...cur]}else cur=[-1,0]});
    canon=best[1]>1?(g.slice(0,best[0]).join(':')+'::'+g.slice(best[0]+best[1]).join(':')):g.join(':');
    ptr=expanded.replace(/:/g,'').split('').reverse().join('.')+'.ip6.arpa'}
  const special=ranges.length>0&&!(v===6&&ranges.every(r=>['Teredo','6to4','NAT64','IPv4 mappée'].includes(r.label)));
  const out={version:v,input:ip,canonical:canon,expanded,integer:n.toString(),hex:'0x'+n.toString(16).padStart(bits/4,'0'),
    binary:n.toString(2).padStart(bits,'0').match(v===4?/.{8}/g:/.{16}/g).join(v===4?'.':':'),reverse_pointer:ptr,
    is_public:!special&&(v===4||inRange(n,'2000::/3',128,parse6)),special_ranges:ranges};
  if(v===4){const f=Number(n>>24n);out.historic_class=f<128?'A':f<192?'B':f<224?'C':f<240?'D (multicast)':'E (réservé)'}
  return out}
