FROM node:22-alpine AS builder

WORKDIR /app
COPY package.json ./
RUN npm install
COPY . .
RUN npm run build

FROM node:22-alpine
WORKDIR /app
COPY --from=builder /app/.next ./.next
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/package.json ./
COPY --from=builder /app/public ./public 2>/dev/null || true

ENV NODE_ENV=production
ENV PORT=4000
EXPOSE 4000
CMD ["npm", "start", "--", "-H", "0.0.0.0", "-p", "4000"]
