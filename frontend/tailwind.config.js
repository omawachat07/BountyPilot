/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        canvas: '#080D1A',
        surface: {
          DEFAULT: '#0F172A',
          raised: '#1E293B',
          overlay: '#162032',
        },
        border: {
          DEFAULT: '#334155',
          subtle: '#1E293B',
        },
        brand: {
          emerald: '#10B981',
          cyan: '#06B6D4',
          blue: '#3B82F6',
          dark: '#0B3B36',
        },
        sev: {
          critical: '#EF4444',
          'critical-bg': '#450A0A',
          high: '#F97316',
          'high-bg': '#431407',
          medium: '#F59E0B',
          'medium-bg': '#451A03',
          low: '#38BDF8',
          'low-bg': '#082F49',
          info: '#94A3B8',
          'info-bg': '#1E293B',
          resolved: '#10B981',
          'resolved-bg': '#064E3B',
        }
      },
      fontFamily: {
        sans: ['"IBM Plex Sans"', '-apple-system', 'BlinkMacSystemFont', 'Segoe UI', 'Roboto', 'sans-serif'],
        mono: ['"IBM Plex Mono"', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'monospace'],
      }
    },
  },
  plugins: [],
}
