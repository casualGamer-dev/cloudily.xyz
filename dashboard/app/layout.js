import '@/app/globals.css';
import RootLayoutClient from './RootLayoutClient';

export const metadata = {
  title: 'cloudily.xyz - Network immune system',
  description: 'Fleet dashboard for cloudily.xyz nodes',
  icons: {
    icon: '/favicon.svg',
  },
  robots: 'noindex,nofollow',
};

export const viewport = {
  width: 'device-width',
  initialScale: 1,
  maximumScale: 5,
  viewportFit: 'cover',
};

export default function RootLayout({ children }) {
  return (
    <html lang="en" suppressHydrationWarning data-theme="night" className="scroll-smooth">
      <head>
        <meta charSet="utf-8" />
        <meta name="theme-color" content="#070e17" />
        <script dangerouslySetInnerHTML={{ __html: "try{var t=localStorage.getItem('theme');if(t==='day'||t==='night')document.documentElement.dataset.theme=t}catch(e){}" }} />
      </head>
      <body className="bg-ground text-ink overflow-x-hidden">
        <RootLayoutClient>{children}</RootLayoutClient>
      </body>
    </html>
  );
}
