// server.js - SchemaForge API Server
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');

const app = express();
const port = process.env.PORT || 8000;

// Middleware
app.use(helmet());
app.use(cors());
app.use(express.json({ limit: '10mb' }));

// Rate limiting
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100 // limit each IP to 100 requests per windowMs
});
app.use('/api', limiter);

// In-memory storage (replace with real database later)
let users = [];
let projects = [];
let currentUserId = 1;
let currentProjectId = 1;

// JWT middleware
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ error: 'Access token required' });
  }

  jwt.verify(token, process.env.JWT_SECRET || 'your-secret-key', (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid token' });
    req.user = user;
    next();
  });
};

// Plan limits middleware
const checkPlanLimits = (req, res, next) => {
  const user = users.find(u => u.id === req.user.id);
  
  if (req.path.includes('/projects') && req.method === 'POST') {
    const userProjects = projects.filter(p => p.user_id === req.user.id);
    
    if (user.plan === 'free' && userProjects.length >= 1) {
      return res.status(403).json({ 
        error: 'Free plan limited to 1 project. Upgrade to Pro for unlimited projects.',
        upgradeUrl: '/pricing'
      });
    }
  }
  
  req.userPlan = user.plan;
  next();
};

// ==================== AUTH ROUTES ====================

// Sign up
app.post('/api/auth/signup', async (req, res) => {
  try {
    const { email, password } = req.body;
    
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password required' });
    }
    
    // Check if user exists
    const existingUser = users.find(u => u.email === email);
    if (existingUser) {
      return res.status(400).json({ error: 'User already exists' });
    }
    
    // Hash password
    const passwordHash = await bcrypt.hash(password, 10);
    
    // Create user
    const user = {
      id: currentUserId++,
      email,
      password_hash: passwordHash,
      plan: 'free',
      created_at: new Date().toISOString()
    };
    
    users.push(user);
    
    // Generate JWT
    const token = jwt.sign(
      { id: user.id, email: user.email },
      process.env.JWT_SECRET || 'your-secret-key',
      { expiresIn: '7d' }
    );
    
    res.status(201).json({
      user: {
        id: user.id,
        email: user.email,
        plan: user.plan,
        joinDate: user.created_at
      },
      token
    });
  } catch (error) {
    console.error('Signup error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    
    // Find user
    const user = users.find(u => u.email === email);
    if (!user) {
      return res.status(400).json({ error: 'Invalid credentials' });
    }
    
    // Check password
    const validPassword = await bcrypt.compare(password, user.password_hash);
    if (!validPassword) {
      return res.status(400).json({ error: 'Invalid credentials' });
    }
    
    // Generate JWT
    const token = jwt.sign(
      { id: user.id, email: user.email },
      process.env.JWT_SECRET || 'your-secret-key',
      { expiresIn: '7d' }
    );
    
    res.json({
      user: {
        id: user.id,
        email: user.email,
        plan: user.plan,
        joinDate: user.created_at
      },
      token
    });
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// ==================== PROJECT ROUTES ====================

// Get all projects for user
app.get('/api/projects', authenticateToken, (req, res) => {
  try {
    const userProjects = projects.filter(p => p.user_id === req.user.id);
    res.json(userProjects);
  } catch (error) {
    console.error('Get projects error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Get specific project
app.get('/api/projects/:id', authenticateToken, (req, res) => {
  try {
    const project = projects.find(p => p.id === parseInt(req.params.id) && p.user_id === req.user.id);
    
    if (!project) {
      return res.status(404).json({ error: 'Project not found' });
    }
    
    res.json(project);
  } catch (error) {
    console.error('Get project error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Create new project
app.post('/api/projects', authenticateToken, checkPlanLimits, (req, res) => {
  try {
    const { name, schema_data, db_type } = req.body;
    
    if (!name || !schema_data || !db_type) {
      return res.status(400).json({ error: 'Name, schema_data, and db_type required' });
    }
    
    const project = {
      id: currentProjectId++,
      user_id: req.user.id,
      name,
      schema_data,
      db_type,
      last_modified: new Date().toISOString(),
      created_at: new Date().toISOString()
    };
    
    projects.push(project);
    
    res.status(201).json(project);
  } catch (error) {
    console.error('Create project error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Update project
app.put('/api/projects/:id', authenticateToken, (req, res) => {
  try {
    const { name, schema_data, db_type } = req.body;
    const projectIndex = projects.findIndex(p => p.id === parseInt(req.params.id) && p.user_id === req.user.id);
    
    if (projectIndex === -1) {
      return res.status(404).json({ error: 'Project not found' });
    }
    
    projects[projectIndex] = {
      ...projects[projectIndex],
      name,
      schema_data,
      db_type,
      last_modified: new Date().toISOString()
    };
    
    res.json(projects[projectIndex]);
  } catch (error) {
    console.error('Update project error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Delete project
app.delete('/api/projects/:id', authenticateToken, (req, res) => {
  try {
    const projectIndex = projects.findIndex(p => p.id === parseInt(req.params.id) && p.user_id === req.user.id);
    
    if (projectIndex === -1) {
      return res.status(404).json({ error: 'Project not found' });
    }
    
    projects.splice(projectIndex, 1);
    
    res.json({ message: 'Project deleted successfully' });
  } catch (error) {
    console.error('Delete project error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// ==================== AI ROUTES ====================

// Generate SQL with AI (simulated)
app.post('/api/ai/generate-sql', authenticateToken, (req, res) => {
  try {
    const { schema, db_type, project_name } = req.body;
    
    if (req.userPlan === 'free') {
      return res.status(403).json({ 
        error: 'AI features require Pro plan',
        upgradeUrl: '/pricing'
      });
    }
    
    // Simulate AI SQL generation
    let sql = `-- Generated by SchemaForge AI\n-- Database: ${db_type.toUpperCase()}\n-- Project: ${project_name}\n\n`;
    
    schema.forEach(table => {
      sql += `CREATE TABLE ${table.name} (\n`;
      
      const columnDefs = table.columns.map(col => {
        let def = `  ${col.name} ${col.type}`;
        if (col.constraints) def += ` ${col.constraints}`;
        return def;
      });
      
      sql += columnDefs.join(',\n');
      sql += `\n);\n\n`;
    });
    
    // Add rollback script
    sql += `-- ROLLBACK SCRIPT\n`;
    schema.forEach(table => {
      sql += `-- DROP TABLE IF EXISTS ${table.name};\n`;
    });
    
    res.json({
      sql: sql,
      safety_score: 85,
      suggestions: ['Schema looks good!', 'Consider adding indexes for performance']
    });
    
  } catch (error) {
    console.error('AI SQL generation error:', error);
    res.status(500).json({ error: 'Error generating SQL' });
  }
});

// ==================== BILLING ROUTES ====================

// Create checkout session (simulated)
app.post('/api/billing/create-checkout', authenticateToken, (req, res) => {
  try {
    const { plan } = req.body;
    
    // Simulate Stripe checkout URL
    const checkout_url = `https://checkout.stripe.com/pay/simulated-${plan}-${req.user.id}`;
    
    res.json({ checkout_url });
    
  } catch (error) {
    console.error('Checkout creation error:', error);
    res.status(500).json({ error: 'Error creating checkout session' });
  }
});

// ==================== HEALTH CHECK ====================

app.get('/health', (req, res) => {
  res.json({ 
    status: 'OK', 
    timestamp: new Date().toISOString(),
    service: 'SchemaForge API'
  });
});

// Start server
app.listen(port, () => {
  console.log(`🚀 SchemaForge API server running on port ${port}`);
  console.log(`📊 Health check: http://localhost:${port}/health`);
});