import express from 'express';
import cors from 'cors';
import { PrismaClient } from '@prisma/client';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';

const app = express();
const prisma = new PrismaClient();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'supersecretkey123';

app.use(cors());
app.use(express.json());

// Auth Middleware
const authenticateToken = (req: any, res: any, next: any) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  
  if (token == null) return res.status(401).json({ error: 'Unauthorized' });

  jwt.verify(token, JWT_SECRET, (err: any, user: any) => {
    if (err) return res.status(403).json({ error: 'Forbidden' });
    req.user = user;
    next();
  });
};

// -- Auth Routes --

// Setup initial user (since no separate register page requested)
app.post('/api/auth/setup', async (req, res) => {
  try {
    const { email, password, name } = req.body;
    let user = await prisma.user.findUnique({ where: { email } });
    if (user) {
      return res.status(400).json({ error: 'User already exists' });
    }
    const hashedPassword = await bcrypt.hash(password, 10);
    user = await prisma.user.create({
      data: { email, password: hashedPassword, name }
    });
    res.json({ message: 'User created' });
  } catch (error) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await prisma.user.findUnique({ where: { email } });
    if (!user) return res.status(400).json({ error: 'Invalid credentials' });

    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword) return res.status(400).json({ error: 'Invalid credentials' });

    const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, user: { id: user.id, email: user.email, name: user.name } });
  } catch (error) {
    res.status(500).json({ error: 'Server error' });
  }
});

// -- Label Routes --

// Create label
app.post('/api/labels', authenticateToken, async (req: any, res: any) => {
  try {
    const data = req.body;
    const label = await prisma.label.create({
      data: {
        ...data,
        userId: req.user.id
      }
    });
    res.json(label);
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Server error creating label' });
  }
});

// Get all labels (with optional search)
app.get('/api/labels', authenticateToken, async (req: any, res: any) => {
  try {
    const { search } = req.query;
    let whereClause: any = { userId: req.user.id };
    
    if (search) {
      whereClause.trackingNumber = { contains: String(search) };
    }
    
    const labels = await prisma.label.findMany({
      where: whereClause,
      orderBy: { createdAt: 'desc' }
    });
    res.json(labels);
  } catch (error) {
    res.status(500).json({ error: 'Server error fetching labels' });
  }
});

// Get Dashboard Stats
app.get('/api/stats', authenticateToken, async (req: any, res: any) => {
  try {
    const userId = req.user.id;
    const now = new Date();
    
    const startOfToday = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    const startOf7DaysAgo = new Date();
    startOf7DaysAgo.setDate(now.getDate() - 7);

    const [total, today, last7Days, refund, delivered, canceled] = await Promise.all([
      prisma.label.count({ where: { userId } }),
      prisma.label.count({ where: { userId, createdAt: { gte: startOfToday } } }),
      prisma.label.count({ where: { userId, createdAt: { gte: startOf7DaysAgo } } }),
      prisma.label.count({ where: { userId, status: 'refund' } }),
      prisma.label.count({ where: { userId, status: 'delivered' } }),
      prisma.label.count({ where: { userId, status: 'canceled' } }),
    ]);

    res.json({ total, today, last7Days, refund, delivered, canceled });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Server error fetching stats' });
  }
});

// Start Server
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
