import {createHash} from 'node:crypto'
import {lstat,open,realpath} from 'node:fs/promises'
import {resolve} from 'node:path'
import {execFile} from 'node:child_process'
import {promisify} from 'node:util'
export type Baseline=Map<string,string>
export function diff(before:Baseline,after:Baseline){
 return [...new Set([...before.keys(),...after.keys()])].filter(k=>before.get(k)!==after.get(k)).map(file=>({
 type:'file_changed',category:'integrity',severity:3,message:file+(!before.has(file)?' added':!after.has(file)?' removed':' modified')
 }))
}
const allowed=['apps/api/package.json','apps/web/package.json','apps/api/prisma/schema.prisma','apps/web/index.html','data/inbox/events.json','data/inbox/windows.json']
export async function readApproved(root:string,name:string){
 if(!allowed.includes(name))throw Error('Outside approved manifest')
 const path=resolve(root,name)
 try{
 if((await realpath(path)).toLowerCase()!==path.toLowerCase())throw Error('Redirected path')
 const meta=await lstat(path)
 if(!meta.isFile()||meta.nlink!==1||meta.size>100000)throw Error('Unsupported file')
 const handle=await open(path,'r')
 try{
 const check=await handle.stat()
 if(check.ino!==meta.ino||check.dev!==meta.dev||check.nlink!==1||check.size!==meta.size)throw Error('Changed during read')
 const buffer=Buffer.alloc(meta.size+1)
 const {bytesRead}=await handle.read(buffer)
 if(bytesRead!==meta.size)throw Error('Incomplete read')
 return buffer.subarray(0,bytesRead).toString('utf8')
 }finally{await handle.close()}
 }catch(error){
 if((error as NodeJS.ErrnoException).code==='ENOENT')return undefined
 throw error
 }
}
export async function snapshot(root:string){
 const result:Baseline=new Map()
 for(const name of allowed.slice(0,4)){
 const body=await readApproved(root,name)
 if(body!==undefined)result.set(name,createHash('sha256').update(body).digest('hex'))
 }
 return result
}
// Aggregate counters only. No PIDs, endpoints, process names or packet contents.
export async function counters(){
 const script="$ErrorActionPreference='Stop'; $s=[Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetTcpIPv4Statistics(); Write-Output ($s.CurrentConnections.ToString()+','+$s.FailedConnectionAttempts.ToString()+','+$s.SegmentsResent.ToString())"
 const {stdout}=await promisify(execFile)('C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',['-NoProfile','-NonInteractive','-Command',script],{windowsHide:true,timeout:5000,maxBuffer:4096})
 if(!/^\d+,\d+,\d+$/.test(stdout.trim()))throw Error('TCP counters unavailable')
 const [connections,failed,retransmitted]=stdout.trim().split(',')
 return {type:'tcp_sample',category:'network',severity:0,message:'IPv4 TCP connections '+connections+' | failures '+failed+' | retransmitted segments '+retransmitted}
}
