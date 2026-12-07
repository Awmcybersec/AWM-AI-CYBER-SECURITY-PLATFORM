import type { Metadata } from 'next';
import { DM_Sans, JetBrains_Mono, Plus_Jakarta_Sans } from 'next/font/google';
import './globals.css';

const plusJakarta = Plus_Jakarta_Sans({
  subsets: ['latin'],
  weight: ['400', '500', '600', '700'],
  variable: '--font-jakarta',
  display: 'swap',
});

const dmSans = DM_Sans({
  subsets: ['latin'],
  weight: ['400', '500', '600', '700'],
  variable: '--font-dm-sans',
  display: 'swap',
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ['latin'],
  weight: ['400', '500', '600'],
  variable: '--font-jetbrains',
  display: 'swap',
});

export const metadata: Metadata = {
  title: 'AWM AI CYBER SECURITY PLATFORM',
  description:
    'Enterprise Security Testing, Engineering & Intelligence. Built by AWM. Engineered by Eng. Abdulkadir Mohamud.',
  openGraph: {
    title: 'AWM AI CYBER SECURITY PLATFORM',
    description:
      'Enterprise Security Testing, Engineering & Intelligence. Built by AWM. Engineered by Eng. Abdulkadir Mohamud.',
    type: 'website',
  },
  twitter: {
    card: 'summary_large_image',
    title: 'AWM AI CYBER SECURITY PLATFORM',
    description:
      'Enterprise Security Testing, Engineering & Intelligence. Built by AWM. Engineered by Eng. Abdulkadir Mohamud.',
  },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html
      lang="en"
      className={`dark ${plusJakarta.variable} ${dmSans.variable} ${jetbrainsMono.variable}`}
    >
      <body className="min-h-screen bg-[#070b14] text-slate-100 antialiased" suppressHydrationWarning>
        {children}
      </body>
    </html>
  );
}
