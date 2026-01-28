import express from 'express';
import multer from 'multer';
import cors from 'cors';
import dotenv from 'dotenv';
import helmet from 'helmet';
import morgan from 'morgan';
import rateLimit from 'express-rate-limit';
import { S3Client, PutObjectCommand } from '@aws-sdk/client-s3';
import admin from 'firebase-admin';
import crypto from 'crypto';

// ============================================
// ENV SETUP
// ============================================
dotenv.config();

const PORT = process.env.PORT || 4000;
const NODE_ENV = process.env.NODE_ENV || 'development';

const {
  FIREBASE_PROJECT_ID,
  FIREBASE_PRIVATE_KEY,
  FIREBASE_CLIENT_EMAIL,
  R2_ACCOUNT_ID,
  R2_ACCESS_KEY_ID,
  R2_SECRET_ACCESS_KEY,
  R2_BUCKET_NAME = 'localme',
  R2_PUBLIC_BASE_URL,
  CORS_ORIGIN = '*',
} = process.env;

// ============================================
// HARD FAIL ON MISCONFIG
// ============================================

// R2 URL validation (FIXED ✅)
if (!R2_PUBLIC_BASE_URL) {
  console.error('❌ R2_PUBLIC_BASE_URL is required');
  process.exit(1);
}

// R2 credentials validation
const requiredR2Vars = ['R2_ACCOUNT_ID', 'R2_ACCESS_KEY_ID', 'R2_SECRET_ACCESS_KEY'];
const missingR2 = requiredR2Vars.filter(v => !process.env[v]);
if (missingR2.length) {
  console.error('❌ Missing R2 env vars:', missingR2.join(', '));
  process.exit(1);
}

// Firebase credentials validation
const requiredFirebaseVars = [
  'FIREBASE_PROJECT_ID',
  'FIREBASE_PRIVATE_KEY',
  'FIREBASE_CLIENT_EMAIL',
];
const missingFirebase = requiredFirebaseVars.filter(v => !process.env[v]);
if (missingFirebase.length) {
  console.error('❌ Missing Firebase env vars:', missingFirebase.join(', '));
  process.exit(1);
}

// ============================================
// APP INIT
// ============================================
const app = express();

// If you deploy behind a reverse proxy (Render, Railway, Nginx, Cloudflare),
// this makes req.ip / rate-limit work correctly.
app.set('trust proxy', 1);

// ============================================
// SECURITY & CORE MIDDLEWARE
// ============================================
app.use(helmet());

app.use(morgan(NODE_ENV === 'production' ? 'combined' : 'dev'));

// Request ID (useful for logs)
app.use((req, _, next) => {
  req.requestId = crypto.randomUUID();
  next();
});

// CORS (locked in production)
app.use(
  cors({
    origin: NODE_ENV === 'production'
      ? CORS_ORIGIN.split(',')
      : '*',
    credentials: true,
  })
);

// Request body size limits
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ limit: '1mb', extended: true }));

// ============================================
// RATE LIMITING (UPLOAD ROUTES)
// ============================================
const uploadLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
});
app.use('/api/upload', uploadLimiter);

// ============================================
// MULTER (MEMORY ONLY)
// ============================================
const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 10 * 1024 * 1024,
    files: 1,
  },
});

// ============================================
// FIREBASE ADMIN
// ============================================
admin.initializeApp({
  credential: admin.credential.cert({
    projectId: FIREBASE_PROJECT_ID,
    privateKey: FIREBASE_PRIVATE_KEY.replace(/\\n/g, '\n'),
    clientEmail: FIREBASE_CLIENT_EMAIL,
  }),
});

console.log('✅ Firebase Admin initialized');

// ============================================
// R2 CLIENT
// ============================================
const r2Client = new S3Client({
  region: 'auto',
  endpoint: `https://${R2_ACCOUNT_ID}.r2.cloudflarestorage.com`,
  credentials: {
    accessKeyId: R2_ACCESS_KEY_ID,
    secretAccessKey: R2_SECRET_ACCESS_KEY,
  },
});

// ============================================
// AUTH MIDDLEWARE
// ============================================
async function verifyFirebaseToken(req, res, next) {
  try {
    const auth = req.headers.authorization;
    if (!auth?.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const token = auth.split('Bearer ')[1];
    const decoded = await admin.auth().verifyIdToken(token);

    req.user = { uid: decoded.uid, email: decoded.email };
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired token' });
  }
}

// ============================================
// HELPERS
// ============================================
function getExtension(mime) {
  const map = {
    'image/jpeg': 'jpg',
    'image/png': 'png',
    'image/webp': 'webp',
    'image/gif': 'gif',
    'video/mp4': 'mp4',
    'video/webm': 'webm',
    'video/quicktime': 'mov',
  };
  return map[mime] || null;
}

function validateType(mime, type) {
  return type === 'image'
    ? mime.startsWith('image/')
    : mime.startsWith('video/');
}

async function uploadToR2(file, key) {
  await r2Client.send(
    new PutObjectCommand({
      Bucket: R2_BUCKET_NAME,
      Key: key,
      Body: file.buffer,
      ContentType: file.mimetype,
      ContentLength: file.size,
      CacheControl: 'public, max-age=31536000, immutable',
    })
  );
}

// ============================================
// ROUTES
// ============================================
app.get('/health', (_, res) => {
  res.json({ status: 'ok', time: new Date().toISOString() });
});

app.post(
  '/api/upload/profile',
  verifyFirebaseToken,
  upload.single('file'),
  async (req, res) => {
    try {
      if (!req.file) {
        return res.status(400).json({ error: 'No file uploaded' });
      }

      if (!validateType(req.file.mimetype, 'image')) {
        return res.status(400).json({ error: 'Only images allowed' });
      }

      const ext = getExtension(req.file.mimetype);
      if (!ext) {
        return res.status(400).json({ error: 'Unsupported image format' });
      }

      const key = `profile-images/${req.user.uid}/${crypto.randomUUID()}.${ext}`;
      await uploadToR2(req.file, key);

      res.json({ key, url: `${R2_PUBLIC_BASE_URL}/${key}` });
    } catch (err) {
      console.error(`[${req.requestId}] Profile upload error`, err);
      res.status(500).json({ error: 'Upload failed', requestId: req.requestId });
    }
  }
);

app.post(
  '/api/upload/post',
  verifyFirebaseToken,
  upload.single('file'),
  async (req, res) => {
    try {
      const { mediaType, postId = 'uncategorized' } = req.body;

      if (!req.file) {
        return res.status(400).json({ error: 'No file uploaded' });
      }

      if (!['image', 'video'].includes(mediaType)) {
        return res.status(400).json({ error: 'Invalid mediaType' });
      }

      if (!validateType(req.file.mimetype, mediaType)) {
        return res.status(400).json({ error: 'File type mismatch' });
      }

      const ext = getExtension(req.file.mimetype);
      if (!ext) {
        return res.status(400).json({ error: 'Unsupported media format' });
      }

      const safePostId =
        postId.replace(/[^a-zA-Z0-9-_]/g, '').slice(0, 100) || 'uncategorized';
      const folder = mediaType === 'video' ? 'videos' : 'images';

      const key = `posts/${req.user.uid}/${safePostId}/${folder}/${crypto.randomUUID()}.${ext}`;
      await uploadToR2(req.file, key);

      res.json({ key, url: `${R2_PUBLIC_BASE_URL}/${key}` });
    } catch (err) {
      console.error(`[${req.requestId}] Post upload error`, err);
      res.status(500).json({ error: 'Upload failed', requestId: req.requestId });
    }
  }
);

// ============================================
// FALLBACKS
// ============================================
app.use((_, res) => res.status(404).json({ error: 'Route not found' }));

app.use((err, req, res, next) => {
  console.error(`[${req.requestId}]`, err);
  res.status(500).json({
    error: 'Internal server error',
    requestId: req.requestId,
  });
});

// ============================================
// START SERVER
// ============================================
app.listen(PORT, '0.0.0.0', () => {
  console.log(`🚀 Server running on port ${PORT}`);
  console.log(`🌐 Media base: ${R2_PUBLIC_BASE_URL}`);
});
