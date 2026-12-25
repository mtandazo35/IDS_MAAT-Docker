import { defineConfig } from '@playwright/test'

export default defineConfig({
  testDir: './e2e',
  fullyParallel: false,
  retries: 0,
  reporter: 'list',
  use: {
    baseURL: 'http://localhost:4173/',
    trace: 'off',
    reducedMotion: 'reduce',
    // fechas y selectores de fecha como los ve un usuario en Ecuador (el Chromium del CI arranca en inglés)
    locale: 'es-EC',
    timezoneId: 'America/Guayaquil',
    // IDS_TEMA=dark: segunda pasada de capturas en oscuro (las pantallas sin tema fijado siguen al sistema)
    colorScheme: process.env.IDS_TEMA === 'dark' ? 'dark' : 'light',
  },
  webServer: {
    command: 'npm run preview',
    url: 'http://localhost:4173/',
    reuseExistingServer: !process.env.CI,
    timeout: 60_000,
  },
})
