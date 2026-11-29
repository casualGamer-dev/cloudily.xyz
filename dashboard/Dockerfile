# syntax=docker/dockerfile:1
# cloudily.xyz dashboard. NEXT_PUBLIC_* values are baked in at build time.
FROM node:22-alpine

WORKDIR /app
ARG NEXT_PUBLIC_API_URL
ARG NEXT_PUBLIC_PRIVY_APP_ID
ENV NEXT_PUBLIC_API_URL=$NEXT_PUBLIC_API_URL NEXT_PUBLIC_PRIVY_APP_ID=$NEXT_PUBLIC_PRIVY_APP_ID

COPY package.json package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm install --no-audit --no-fund

COPY . .
RUN --mount=type=cache,target=/app/.next/cache npm run build && mkdir -p .next/cache && chown -R node:node /app
USER node

EXPOSE 3002
CMD ["npm", "start"]
