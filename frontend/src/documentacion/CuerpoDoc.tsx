import { cn } from '../lib/utils'

/**
 * Estilos del cuerpo de un tema. El HTML viene del propio paquete (contenido estático
 * generado de la guía vieja, ver `contenido.ts`), nunca de la API ni del usuario.
 */
const ESTILO_CUERPO = cn(
  'text-sm leading-relaxed text-ink',
  '[&_p]:my-2.5',
  '[&_h3]:mt-5 [&_h3]:mb-2 [&_h3]:text-[15px] [&_h3]:font-bold [&_h3]:text-ink',
  '[&_ul]:my-2.5 [&_ul]:list-disc [&_ul]:space-y-1 [&_ul]:pl-5',
  '[&_ol]:my-2.5 [&_ol]:list-decimal [&_ol]:space-y-1 [&_ol]:pl-5',
  '[&_b]:font-semibold [&_i]:italic',
  '[&_code]:rounded [&_code]:border [&_code]:border-line [&_code]:bg-surface-2 [&_code]:px-1 [&_code]:py-px [&_code]:font-mono [&_code]:text-xs [&_code]:break-words',
  '[&_pre]:my-3 [&_pre]:overflow-x-auto [&_pre]:rounded-[10px] [&_pre]:border [&_pre]:border-line [&_pre]:bg-surface-2 [&_pre]:p-3 [&_pre]:font-mono [&_pre]:text-xs [&_pre]:whitespace-pre',
  '[&_pre_code]:border-0 [&_pre_code]:bg-transparent [&_pre_code]:p-0',
  '[&_table]:my-3 [&_table]:block [&_table]:max-w-full [&_table]:overflow-x-auto [&_table]:border-collapse [&_table]:rounded-[10px] [&_table]:border [&_table]:border-line',
  '[&_th]:border-b [&_th]:border-line [&_th]:bg-surface-2 [&_th]:px-3 [&_th]:py-2 [&_th]:text-left [&_th]:text-xs [&_th]:font-semibold [&_th]:uppercase [&_th]:tracking-wider [&_th]:text-ink-2',
  '[&_td]:border-t [&_td]:border-line [&_td]:px-3 [&_td]:py-2 [&_td]:align-top [&_td]:min-w-[140px]',
  '[&_span.b]:inline-block [&_span.b]:rounded-full [&_span.b]:px-2.5 [&_span.b]:py-0.5 [&_span.b]:text-xs [&_span.b]:font-bold [&_span.b]:text-white',
  '[&_.muted]:text-xs [&_.muted]:text-ink-2',
)

/** Cuerpo HTML estático de un tema de la documentación. */
export function CuerpoDoc({ html, className }: { html: string; className?: string }) {
  return (
    <div
      className={cn(ESTILO_CUERPO, className)}
      // Contenido estático del propio bundle (no hay datos de usuario ni de la API).
      dangerouslySetInnerHTML={{ __html: html }}
    />
  )
}
