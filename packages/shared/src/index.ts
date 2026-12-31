/** Dataset selector shared by REST clients. */
export interface Dataset { sim: boolean }
export interface IndicatorImport extends Dataset {
  format: 'json' | 'csv'
  content: string
}
export type IncidentStatus = 'Detected' | 'Assigned' | 'Investigating' | 'Containment Recommended' | 'Remediation Recommended' | 'Resolved' | 'Closed'
