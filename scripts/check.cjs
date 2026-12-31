const os=require('node:os')
const {execFileSync}=require('node:child_process')
const budgets={typecheck:330,assets:260,suite:315,install:350,generate:400,compile:480,bundle:440,test:400,api:220,web:210,probe:100,browser:530}
const stage=process.argv[2]==='--ports'?(process.argv.includes('3010')?'api':'web'):process.argv[2]||'install'
if(!Object.hasOwn(budgets,stage))throw Error('Unknown resource profile')
const available=Math.floor(os.freemem()/1048576)
console.log({stage,availableMiB:available,estimatedMiB:budgets[stage],reserveMiB:300})
if(available<budgets[stage]+300)throw Error('Insufficient headroom for '+stage)
if(process.argv.includes('--ports')){
 const output=execFileSync('powershell.exe',['-NoProfile','-NonInteractive','-Command',"$ErrorActionPreference='Stop'; [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() | ForEach-Object { $_.Port }"],{encoding:'utf8'})
 const active=new Set(output.trim().split(/\s+/))
 for(const port of process.argv.slice(3)){
 if(!['5178','3010'].includes(port)||active.has(port))throw Error('Port unavailable: '+port)
 }
}
