import {createHash} from 'node:crypto'
import {isIP} from 'node:net'
export const hash=(s:string)=>createHash('sha256').update(s).digest('hex')
export const lifecycle=['Detected','Assigned','Investigating','Containment Recommended','Remediation Recommended','Resolved','Closed']
export function canMove(from:string,to:string){return lifecycle.includes(from)&&(from===to||lifecycle.indexOf(to)===lifecycle.indexOf(from)+1)}
export const defaults:Record<string,number>={
 api_burst:1,denial_burst:1,login_failed:5,login_recovery:1,abnormal_auth:1,privilege_change:1,app_error:5,api_request:100,unauthorized:4,file_changed:1,resource_high:2,access_denied:5,indicator:1,network_suspicious:1,volume:200,collector_down:1
}
export function redact(s:string){
 if(/pass(word|wd)?|secret|authorization|cookie|bearer|token|(?:api|private)[ _-]?key|eyJ[\w-]+\.|:\/\/[^/\s]+@|[?&]\w+=/i.test(s))return '[redacted]'
 return s.replace(/[\u0000-\u001f]/g,' ').slice(0,1500)
}
export function indicator(type:string,input:string){
 const v=input.trim()
 if(type==='IP'&&isIP(v))return v.toLowerCase()
 if(type==='Hash'&&/^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$/i.test(v))return v.toLowerCase()
 if(type==='Domain'&&v.length<=253&&/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(v))return v.toLowerCase()
 if(type==='URL'){
 const u=new URL(v)
 if(['http:','https:'].includes(u.protocol)&&!u.username&&!u.password&&!u.search&&!u.hash&&redact(v)===v)return u.href
 }
 throw Error('Invalid indicator')
}
export function score(severity:number,confidence:number,frequency:number,criticality:number,related:number,history:number,match:boolean){
 const factors={severity:severity*8,confidence:Math.round(confidence*.15),frequency:Math.min(12,frequency*2),criticality:criticality*2,related:Math.min(8,related),history:Math.min(8,history*2),indicator:match?20:0}
 const score=Math.min(100,Object.values(factors).reduce((a,b)=>a+b,0))
 return {score,factors:JSON.stringify({...factors,classification:['Informational','Low','Medium','High','Critical'][Math.min(4,Math.floor(score/20))]})}
}
export function triggered(rule:{type:string,threshold:number},type:string,count:number,failures:number,hit:boolean){
 return count>=rule.threshold&&(rule.type===type||rule.type==='volume'||(rule.type==='login_recovery'&&type==='login_success'&&failures>=3)||(rule.type==='indicator'&&hit))
}
export function csv(rows:Record<string,unknown>[]){
 const keys=Array.from(new Set(rows.flatMap(r=>Object.keys(r))))
 function cell(x:unknown){
 let s=typeof x==='object'?JSON.stringify(x):String(x??'')
 if(/^\s*[=+\-@\t\r\n]/.test(s))s="'"+s
 return '"'+s.replaceAll('"','""')+'"'
 }
 return [keys,...rows.map(r=>keys.map(k=>r[k]))].map(row=>row.map(cell).join(',')).join('\r\n')
}
export const fingerprint=(record:object)=>hash(JSON.stringify(record))
