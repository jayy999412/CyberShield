import {display,type Row} from './client'
import {Actions,type Run} from './forms'
export function Table({rows,path='',run,sim=false,admin=false,write=false}:{rows:Row[],path?:string,run?:Run,sim?:boolean,admin?:boolean,write?:boolean}){
 if(!rows.length)return <p className="empty">No records in this view</p>
 const keys=Object.keys(rows[0]!).filter(k=>!['fingerprint','metadata','previous','digest','id','sim'].includes(k)&&!k.endsWith('Id')&&typeof rows[0]![k]!=='object').slice(0,8)
 return <section className="table"><table><thead><tr>{keys.map(k=><th key={k}>{k}</th>)}<th>Inspect</th></tr></thead>
 <tbody>{rows.map((row,i)=><tr key={String(row.id??i)}>{keys.map(k=><td key={k}><span className={k==='severity'?'level s'+row[k]:''}>{display(k,row[k])}</span></td>)}<td><details><summary>Details</summary><pre>{JSON.stringify(row,null,2)}</pre></details>
 {run&&<Actions {...{path,row,run,sim,admin,write}}/>}</td></tr>)}</tbody></table></section>
}
