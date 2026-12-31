import {guestSession,checkGuest} from './guest'
test('independent guest tickets expire after ten minutes',()=>{
 jest.useFakeTimers()
 try{
 const a=guestSession(),b=guestSession()
 expect(a.ticket).not.toBe(b.ticket)
 expect(()=>checkGuest('Bearer '+a.ticket)).not.toThrow()
 jest.advanceTimersByTime(601000)
 expect(()=>checkGuest('Bearer '+a.ticket)).toThrow()
 }finally{jest.useRealTimers()}
})
