import type { NextConfig } from 'next';

const nextConfig: NextConfig = {
  reactStrictMode: true,
  eslint: {
    ignoreDuringBuilds: true,
  },
  typescript: {
    // Enforced upfront by `npx tsc --noEmit` in package.json build script to avoid 4GB container OOM after webpack
    ignoreBuildErrors: true,
  },
  serverExternalPackages: ['node:sqlite'],
  images: {
    remotePatterns: [
      {
        protocol: 'https',
        hostname: 'picsum.photos',
        port: '',
        pathname: '/**',
      },
    ],
  },
  distDir: process.env.NEXT_DIST_DIR || (process.env.NODE_ENV === 'production' ? '.next' : '.next-dev'),
  output: 'standalone',
  transpilePackages: ['motion', '@novnc/novnc'],
  experimental: {
    webpackMemoryOptimizations: true,
    cpus: 1,
  },
  webpack: (config, { dev, isServer }) => {
    if (isServer) {
      const existingExternals = Array.isArray(config.externals) ? config.externals : [];
      config.externals = [...existingExternals, 'node:sqlite'];
    } else {
      config.experiments = {
        ...(config.experiments || {}),
        topLevelAwait: true,
      };
      config.output = {
        ...(config.output || {}),
        environment: {
          ...(config.output?.environment || {}),
          asyncFunction: true,
        },
      };
    }
    if (dev && process.env.DISABLE_HMR === 'true') {
      config.watchOptions = {
        ignored: /.*/,
      };
    }
    return config;
  },
  async headers() {
    return [
      {
        source: '/(.*)',
        headers: [
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
          { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=(self)' },
        ],
      },
      {
        source: '/api/:path*',
        headers: [{ key: 'Cache-Control', value: 'no-store, max-age=0' }],
      },
    ];
  },
};

export default nextConfig;
