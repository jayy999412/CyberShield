import {useState} from 'react'
import {useMutation,useQueryClient} from '@tanstack/react-query'
import {FlaskConical,Pause,Play,Square,Layers} from 'lucide-react'
import {api} from './client'
import {Button} from './components/ui/button'

export type Training={
  state:'running'|'paused'|'stopped'
  generated:number
  seconds:number
  scenario:string
  error:string
  choices:{id:string,label:string,size:number}[]
}
type Action='start'|'resume'|'pause'|'stop'|'sample'

export function SimulationPanel({training,admin}:{training:Training,admin:boolean}){
  const client=useQueryClient()
  const [choice,setChoice]=useState(training.scenario)
  const [interval,setIntervalValue]=useState(String(training.seconds))
  const seconds=Number(interval)
  const invalid=!Number.isInteger(seconds)||seconds<3||seconds>300
  const {state,generated,choices}=training
  const running=state==='running'
  const paused=state==='paused'
  const change=useMutation({
    mutationFn:(action:Action)=>api<Training>('monitoring',{
      mode:'simulation',action,...(action==='pause'||action==='stop'?{}:{scenario:choice,seconds})
    }),
    onSettled:()=>client.invalidateQueries({predicate:q=>q.queryKey[1]===true})
  })
  const frozen=change.isPending||!admin
  return <article className="training" aria-labelledby="training-head">
    <div className="training-head">
      <h2 id="training-head"><FlaskConical size={21}/>Simulation Control Panel</h2>
      <span role="status" className={'training-status '+state}>{state}</span>
      <span className="training-count"><b>{generated.toLocaleString()}</b> generated events</span>
    </div>
    <div className="training-fields">
      <label>Training scenario
        <select value={choice} disabled={running||frozen} onChange={e=>setChoice(e.target.value)}>
          <option value="mixed">Mixed · rotate through all scenarios</option>
          {choices.map(c=><option value={c.id} key={c.id}>{c.label} ({c.size})</option>)}
        </select>
      </label>
      <label>Interval in seconds
        <input type="number" min={3} max={300} step={1} value={interval} disabled={running||frozen}
          aria-invalid={invalid} onChange={e=>setIntervalValue(e.target.value)}/>
      </label>
    </div>
    {admin?<div className="training-actions">
      {running?<Button disabled={frozen} onClick={()=>change.mutate('pause')}><Pause size={16}/>Pause Simulation</Button>:
        <Button disabled={frozen||invalid} onClick={()=>change.mutate(paused?'resume':'start')}><Play size={16}/>{paused?'Resume Simulation':'Start Simulation'}</Button>}
      <Button variant="outline" disabled={frozen||state==='stopped'} onClick={()=>change.mutate('stop')}><Square size={15}/>Stop Simulation</Button>
      <Button variant="outline" disabled={frozen||running||invalid} onClick={()=>change.mutate('sample')}><Layers size={16}/>Generate Sample Events</Button>
    </div>:<p>Only administrators can operate the simulator.</p>}
    <p>{running?'Pause to edit settings or generate one batch. Switching views keeps simulation running.':'Generate one batch or run automatically every 3–300 seconds.'} Count includes all retained simulator events.</p>
    {invalid&&<div role="alert">Use a whole number from 3 to 300.</div>}
    {(training.error||change.error)&&<div role="alert">{training.error||change.error?.message}</div>}
  </article>
}