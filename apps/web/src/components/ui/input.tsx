import type {ComponentProps} from 'react'
import {cn} from '@/lib/utils'
export function Input({className,...props}:ComponentProps<'input'>){
 return <input data-slot="input" className={cn('w-full min-w-0 rounded-md border border-input bg-transparent px-3 py-2 text-sm focus-visible:outline-2 focus-visible:outline-ring disabled:opacity-50',className)} {...props}/>
}
