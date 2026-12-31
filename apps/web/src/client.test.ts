import {expect,it} from 'vitest'
import {display} from './client'
it('preserves zero and correctly labels severity',()=>{
 expect(display('events',0)).toBe('0')
 expect(display('severity',4)).toBe('Critical')
 expect(display('severity',0)).toBe('Informational')
 expect(display('latency',null)).toBe('—')
})
