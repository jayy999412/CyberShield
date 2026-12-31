import type {ComponentProps} from 'react'
import {Slot} from '@radix-ui/react-slot'
import {cva} from 'class-variance-authority'
import {cn} from '@/lib/utils'
const style=cva('inline-flex items-center justify-center gap-2 rounded-lg px-4 py-2 text-sm font-semibold transition disabled:opacity-50',{variants:{variant:{default:'bg-teal-300 text-slate-950 hover:bg-teal-200',outline:'border border-slate-600 hover:bg-slate-700'}}})
export function Button({asChild,variant='default',className,...props}:ComponentProps<'button'>&{asChild?:boolean,variant?:'default'|'outline'}){
 const Component=asChild?Slot:'button'
 return <Component data-slot="button" className={cn(style({variant}),className)} {...props}/>
}