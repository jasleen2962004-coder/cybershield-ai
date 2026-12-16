/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: {
        navy: {
          950: '#070b14',
          900: '#0b1120',
          800: '#111a2e',
          700: '#182338',
          600: '#233047',
        },
        electric: {
          400: '#5b9dff',
          500: '#3b82f6',
          600: '#2563eb',
        },
        teal: {
          400: '#2dd4d4',
          500: '#14b8b8',
        },
        safe: '#22c55e',
        medium: '#f59e0b',
        danger: '#ef4444',
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', 'sans-serif'],
      },
      boxShadow: {
        glow: '0 0 30px -8px rgba(59,130,246,0.35)',
      },
    },
  },
  plugins: [],
}
