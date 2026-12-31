import {renderToStaticMarkup} from 'react-dom/server'
import {QueryClient,QueryClientProvider} from '@tanstack/react-query'
import {it,expect} from 'vitest'
import {SimulationPanel,type Training} from './simulation'
function panel(state:Training['state'],admin=true){
 const training:Training={state,scenario:'login_failed',seconds:12,generated:42,error:'',choices:[{id:'login_failed',label:'Repeated failed login records',size:5}]}
 return renderToStaticMarkup(<QueryClientProvider client={new QueryClient()}><SimulationPanel training={training} admin={admin}/></QueryClientProvider>)
}
it('shows persisted totals, interval, scenario and state-specific controls',()=>{
 const idle=panel('stopped')
 for(const label of ['Simulation Control Panel','42','Repeated failed login records','Start Simulation','Generate Sample Events','Stop Simulation','value="12"'])expect(idle).toContain(label)
 expect(panel('running')).toContain('Pause Simulation')
 expect(panel('paused')).toContain('Resume Simulation')
 expect(panel('stopped',false)).not.toContain('Start Simulation')
})
