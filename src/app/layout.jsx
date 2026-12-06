import './globals.css';
import {AuthProvider} from '@/context/AuthContext';
import Navigation from '@/components/Navigation';

export const metadata = {
  title: 'CVE Tracker'
}

export default function RootLayout({children}){
  return (
    <html lang='en'>
      <body>
        <AuthProvider>
          <Navigation />
          {children}
        </AuthProvider>
      </body>
    </html>
  )
}