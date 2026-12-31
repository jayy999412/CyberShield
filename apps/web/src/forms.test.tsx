import {it,expect} from 'vitest'
import {renderToStaticMarkup} from 'react-dom/server'
import {Form} from './forms'
it('offers only the current incident stage and the next stage',()=>{
 const render=(status:string)=>renderToStaticMarkup(<Form path="incidents/update" row={{status}} label="Save" run={async()=>{}}/>)
 const html=render('Investigating')
 expect(html).toContain('Containment Recommended')
 expect(html).not.toContain('Remediation Recommended')
 expect(html).not.toContain('Resolved')
 expect(render('Closed')).not.toContain('Investigating')
})
