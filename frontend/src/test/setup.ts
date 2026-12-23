import '@testing-library/jest-dom/vitest'
import { cleanup } from '@testing-library/react'
import { afterEach, vi } from 'vitest'
afterEach(() => { cleanup(); vi.restoreAllMocks() })

// jsdom no implementa scrollIntoView (la ficha de un punto lo usa al ir a un apartado)
if (!Element.prototype.scrollIntoView) Element.prototype.scrollIntoView = () => {}
// ni window.scrollTo (Ajustes vuelve arriba al cambiar de tarjeta)
window.scrollTo = (() => {}) as typeof window.scrollTo
