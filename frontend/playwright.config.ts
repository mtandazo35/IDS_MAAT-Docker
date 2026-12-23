import { defineConfig } from '@playwright/test'

export default defineConfig({
  testDir: './e2e',
  fullyParallel: false,
  retries: 0,
  reporter: 'list',
  use: {
    baseURL: 'http://localhost:4173/app/',
    trace: 'off',
    reducedMotion: 'reduce',
    // fechas y selectores de fecha como los ve un usuario en Ecuador (el Chromium del CI arranca en inglés)
    locale: 'es-EC',
    timezoneId: 'America/Guayaquil',
  },
  webServer: {
    command: 'npm run preview',
    url: 'http://localhost:4173/app/',
    reuseExistingServer: !process.env.CI,
    timeout: 60_000,
  },
})
