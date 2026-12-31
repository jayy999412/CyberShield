/// <reference types="vite/client" />
export const host=import.meta.env.VITE_API_URL||'http://127.0.0.1:3010'
export const demo=!!import.meta.env.VITE_API_URL
export let token=''
export function setToken(next:string){token=next}
export async function api<T>(path:string,body?:unknown):Promise<T>{
 const response=await fetch((demo&&path.startsWith('auth/')?'':host)+'/api/v1/'+path,{method:body===undefined?'GET':'POST',credentials:'include',headers:{'Content-Type':'application/json','X-CyberShield':'1',Authorization:'Bearer '+token},body:JSON.stringify(body)})
 if(!response.ok){
 const error=await response.json().catch(()=>null)
 throw Error(error?.message||'Request failed ('+response.status+')')
 }
 return response.json()
}
export function save(name:string,body:string){
 const url=URL.createObjectURL(new Blob([body],{type:name.endsWith('.pdf')?'application/pdf':'text/plain'}))
 const link=document.createElement('a');link.href=url;link.download=name;link.click();setTimeout(()=>URL.revokeObjectURL(url),1000)
}
export type Row=Record<string,unknown>
export const levels=['Informational','Low','Medium','High','Critical']
export function display(key:string,value:unknown){
 if(key==='severity'&&typeof value==='number')return levels[value]
 if(typeof value==='number')return value.toLocaleString(undefined,{maximumFractionDigits:1})
 if(typeof value==='boolean')return value?'Yes':'No'
 if(typeof value==='string')return value
 return value==null?'—':JSON.stringify(value)
}
