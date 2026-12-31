import { describe, expect, it } from 'vitest'
import { partirVersiones } from './puntos'

const script = [
  '# cabecera', '#', '# --- RouterOS v7 ---', '/uno \\', '    dos=192.0.2.1', '#',
  '# --- RouterOS v6 (6.49 o superior) ---', '/tres', '',
].join('\n')

describe('partirVersiones', () => {
  it('da cada bloque sin tocar sus líneas y con el salto final', () => {
    expect(partirVersiones(script)).toEqual({
      v7: '# --- RouterOS v7 ---\n/uno \\\n    dos=192.0.2.1\n',
      v6: '# --- RouterOS v6 (6.49 o superior) ---\n/tres\n',
      soloV7: false,
    })
  })

  it('sin las dos marcas no parte nada', () => {
    expect(partirVersiones('/interface ovpn-client add name=ids-vpn')).toBeNull()
  })
})
