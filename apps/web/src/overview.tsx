import {BarChart,Bar,CartesianGrid,ResponsiveContainer,Tooltip,XAxis,YAxis} from 'recharts'
import {Table} from './views'
import type {Row} from './client'
type Point={name:string,value:number}
export default function Overview({data}:{data:Row}){
 return <><div className="cards">{Object.entries(data.metrics as Row).map(([k,v])=><article key={k}><small>{k}</small><strong>{String(v)}</strong></article>)}</div>
 <div className="charts">{Object.entries({volume:'Event volume · UTC',trends:'Alert trends · UTC',severity:'Alert severity · 0–4',rules:'Most triggered rules',sources:'Event sources'}).map(([key,title])=>{
 const points=data[key] as Point[]
 return <article key={key}><h2>{title}</h2>{points.length?<ResponsiveContainer width="100%" height={190}><BarChart data={points}><CartesianGrid vertical={false} stroke="#26384c"/><XAxis dataKey="name" tick={{fontSize:10}}/><YAxis width={35} allowDecimals={false}/><Tooltip cursor={{fill:'#22364c'}} contentStyle={{background:'#0e1829'}}/><Bar dataKey="value" fill={key==='severity'?'#ff996a':'#3ddbc1'} radius={[5,5,0,0]}/></BarChart></ResponsiveContainer>:<p className="empty">Awaiting data</p>}</article>
 })}<article><h2>Latest host sample</h2>{data.health?<pre>{JSON.stringify(data.health,null,2)}</pre>:<p>No sample in range</p>}</article></div>
 <p>Volume, sources and trends cover up to 5,000 recent records per series.</p>
 {['recent','incidents','collectors'].map(k=><div key={k}><h2>{k==='recent'?'Recent events':k}</h2><Table rows={data[k] as Row[]}/></div>)}</>
}
