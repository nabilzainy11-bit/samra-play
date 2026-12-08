/* شبكة سمرة: اتصال بين الكمبيوتر والجوالات عن طريق خدمة وسيطة عامة (MQTT فوق WebSocket)
   تشتغل حتى لو كل جهاز على شبكة مختلفة. الرسائل مشفّرة بمفتاح موجود بس داخل الباركود. */
const SNET=(()=>{
  const BROKERS=['wss://broker.hivemq.com:8884/mqtt','wss://broker.emqx.io:8084/mqtt','wss://test.mosquitto.org:8081/mqtt'];
  const te=new TextEncoder(),td=new TextDecoder();
  const strB=s=>{const b=te.encode(s);return [b.length>>8,b.length&255,...b]};
  const lenB=n=>{const o=[];do{let d=n%128;n=Math.floor(n/128);if(n>0)d|=128;o.push(d)}while(n>0);return o};
  const pkt=(type,flags,body)=>{const h=[(type<<4)|flags,...lenB(body.length)],o=new Uint8Array(h.length+body.length);o.set(h);o.set(body,h.length);return o};

  class Client{
    constructor(onMsg,onState){this.onMsg=onMsg;this.onState=onState||(()=>{});this.subs=new Set();this.bi=0;this.mid=1;this.queue=[];this.closed=false;this.connect()}
    connect(){if(this.closed)return;const ws=new WebSocket(BROKERS[this.bi%BROKERS.length],'mqtt');ws.binaryType='arraybuffer';
      this.ws=ws;this.ok=false;this.buf=new Uint8Array(0);
      const fail=setTimeout(()=>{if(!this.ok)try{ws.close()}catch{}},6000);
      ws.onopen=()=>ws.send(pkt(1,0,[...strB('MQTT'),4,2,0,30,...strB('samra_'+Math.random().toString(36).slice(2,12))]));
      ws.onmessage=e=>this.data(new Uint8Array(e.data));
      ws.onclose=()=>{clearTimeout(fail);clearInterval(this.ping);const was=this.ok;this.ok=false;this.onState(false);
        if(!was)this.bi++;if(!this.closed)setTimeout(()=>this.connect(),was?500:1200)};
      ws.onerror=()=>{try{ws.close()}catch{}}}
    data(chunk){let b=new Uint8Array(this.buf.length+chunk.length);b.set(this.buf);b.set(chunk,this.buf.length);
      for(;;){if(b.length<2)break;let m=1,len=0,i=1,d,okLen=true;
        do{if(i>=b.length){okLen=false;break}d=b[i++];len+=(d&127)*m;m*=128}while(d&128);
        if(!okLen||b.length<i+len)break;
        const type=b[0]>>4,fl=b[0]&15,body=b.slice(i,i+len);b=b.slice(i+len);this.handle(type,fl,body)}
      this.buf=b}
    handle(type,fl,body){
      if(type===2){if(body[1]!==0)return;this.ok=true;this.onState(true);
        this.ping=setInterval(()=>{if(this.ok)try{this.ws.send(new Uint8Array([192,0]))}catch{}},20000);
        this.subs.forEach(t=>this.sendSub(t));const q=this.queue;this.queue=[];q.forEach(a=>this.publish(...a))}
      else if(type===3){const tl=(body[0]<<8)|body[1],topic=td.decode(body.slice(2,2+tl));let p=2+tl;if((fl>>1)&3)p+=2;
        const msg=td.decode(body.slice(p));if(msg)this.onMsg(topic,msg)}}
    sendSub(t){const id=(this.mid++%65535)||1;this.ws.send(pkt(8,2,[id>>8,id&255,...strB(t),0]))}
    subscribe(t){this.subs.add(t);if(this.ok)this.sendSub(t)}
    publish(t,msg){if(!this.ok){this.queue.push([t,msg]);if(this.queue.length>200)this.queue.shift();return}
      try{this.ws.send(pkt(3,0,[...strB(t),...te.encode(msg)]))}catch{this.queue.push([t,msg])}}
    close(){this.closed=true;clearInterval(this.ping);try{this.ws.send(new Uint8Array([224,0]));this.ws.close()}catch{}}
  }

  /* تشفير AES-GCM (لو المتصفح يدعمه) */
  const b64=u=>{let s='';for(const x of u)s+=String.fromCharCode(x);return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')};
  const ub64=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')+'='.repeat((4-s.length%4)%4)),c=>c.charCodeAt(0));
  const canCrypt=!!(window.crypto&&crypto.subtle);
  async function key(raw){return canCrypt&&raw?crypto.subtle.importKey('raw',raw,'AES-GCM',false,['encrypt','decrypt']):null}
  /* مفتاح مأخوذ من رمز الغرفة نفسه: يكفي الرمز (أو الرابط القصير) عشان تدخل */
  async function roomKey(room){if(!canCrypt||!room)return null;
    const h=await crypto.subtle.digest('SHA-256',te.encode('samra-room-key/v1/'+room));return key(new Uint8Array(h))}
  async function enc(k,obj){const s=JSON.stringify(obj);if(!k)return 'p'+s;
    const iv=crypto.getRandomValues(new Uint8Array(12)),ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},k,te.encode(s)));
    const o=new Uint8Array(12+ct.length);o.set(iv);o.set(ct,12);return 'e'+b64(o)}
  async function dec(k,s){if(s[0]==='p')return JSON.parse(s.slice(1));if(!k)throw 0;const b=ub64(s.slice(1));
    return JSON.parse(td.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:b.slice(0,12)},k,b.slice(12))))}
  const rand=n=>{const a='ABCDEFGHJKMNPQRSTUVWXYZ23456789';let s='';const r=crypto.getRandomValues(new Uint8Array(n));for(const x of r)s+=a[x%a.length];return s};
  return {Client,key,roomKey,enc,dec,b64,ub64,rand,canCrypt,base:room=>'samra-play/v1/'+room+'/'};
})();
