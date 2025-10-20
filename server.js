// ============================================
// HOSPITAL AUTHORIZATION SYSTEM
// Implements: JWT, OAuth 2.0, RBAC, ABAC
// ============================================

const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const session = require('express-session');
const passport = require('passport');
const GoogleStrategy = require('passport-google-oauth20').Strategy;
require('dotenv').config();

const app = express();

// ============================================
// CONFIGURATION
// ============================================

const JWT_SECRET = process.env.JWT_SECRET || 'hospital-secret-key-change-in-production';
const JWT_EXPIRES_IN = '1h';
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || 'YOUR_GOOGLE_CLIENT_ID';
const GOOGLE_CLIENT_SECRET = process.env.GOOGLE_CLIENT_SECRET || 'YOUR_GOOGLE_CLIENT_SECRET';
const CALLBACK_URL = process.env.CALLBACK_URL || 'http://localhost:3000/auth/google/callback';
const SESSION_SECRET = process.env.SESSION_SECRET || 'hospital-session-secret';

// ============================================
// MIDDLEWARE SETUP
// ============================================

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));

// Session middleware for OAuth
app.use(session({
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    secure: false, // Set to true in production with HTTPS
    maxAge: 24 * 60 * 60 * 1000
  }
}));

app.use(passport.initialize());
app.use(passport.session());

// ============================================
// DATA STORAGE (In-Memory Database)
// ============================================

// Users with different roles
const users = [
  {
    id: 1,
    username: 'admin',
    passwordHash: '$2a$10$hSkOnXiBbJotLo7Ixeyg8OALR8WUqollrGks6iYfMi9BUd6m80D7a', // admin123
    role: 'admin',
    email: 'admin@hospital.com',
    attributes: {
      department: 'Administration',
      clearanceLevel: 'high'
    }
  },
  {
    id: 2,
    username: 'dr.smith',
    passwordHash: '$2a$10$VdxjnjKg1SzAH6MKY2W/MuZlVqZJHymIj0xM1Mr1vT5cVgLnz7lEy', // user123
    role: 'doctor',
    email: 'dr.smith@hospital.com',
    attributes: {
      department: 'Cardiology',
      clearanceLevel: 'high',
      licenseNumber: 'DOC-001'
    }
  },
  {
    id: 3,
    username: 'dr.jones',
    passwordHash: '$2a$10$VdxjnjKg1SzAH6MKY2W/MuZlVqZJHymIj0xM1Mr1vT5cVgLnz7lEy', // user123
    role: 'doctor',
    email: 'dr.jones@hospital.com',
    attributes: {
      department: 'Neurology',
      clearanceLevel: 'high',
      licenseNumber: 'DOC-002'
    }
  },
  {
    id: 4,
    username: 'nurse.mary',
    passwordHash: '$2a$10$VdxjnjKg1SzAH6MKY2W/MuZlVqZJHymIj0xM1Mr1vT5cVgLnz7lEy', // user123
    role: 'nurse',
    email: 'nurse.mary@hospital.com',
    attributes: {
      department: 'Cardiology',
      clearanceLevel: 'medium',
      employeeId: 'NUR-001'
    }
  },
  {
    id: 5,
    username: 'patient.john',
    passwordHash: '$2a$10$VdxjnjKg1SzAH6MKY2W/MuZlVqZJHymIj0xM1Mr1vT5cVgLnz7lEy', // user123
    role: 'patient',
    email: 'john.doe@email.com',
    attributes: {
      department: null,
      clearanceLevel: 'low',
      patientId: 'PAT-001'
    }
  }
];

// Medical Records
let medicalRecords = [
  {
    id: 1,
    patientId: 5,
    patientName: 'patient.john',
    department: 'Cardiology',
    assignedDoctor: 'dr.smith',
    diagnosis: 'Hypertension',
    treatment: 'Blood pressure medication',
    classification: 'confidential',
    createdBy: 'dr.smith',
    createdAt: new Date('2025-01-15')
  },
  {
    id: 2,
    patientId: 5,
    patientName: 'patient.john',
    department: 'Cardiology',
    assignedDoctor: 'dr.smith',
    diagnosis: 'Regular checkup',
    treatment: 'None required',
    classification: 'public',
    createdBy: 'nurse.mary',
    createdAt: new Date('2025-01-20')
  }
];

let nextRecordId = medicalRecords.length + 1;

// Appointments
let appointments = [
  {
    id: 1,
    patientId: 5,
    patientName: 'patient.john',
    doctorId: 2,
    doctorName: 'dr.smith',
    department: 'Cardiology',
    date: '2025-10-25',
    time: '10:00',
    status: 'scheduled'
  }
];

let nextAppointmentId = appointments.length + 1;

// Refresh tokens storage
const refreshTokens = new Set();

// ============================================
// GOOGLE OAUTH CONFIGURATION
// ============================================

passport.use(new GoogleStrategy({
  clientID: GOOGLE_CLIENT_ID,
  clientSecret: GOOGLE_CLIENT_SECRET,
  callbackURL: CALLBACK_URL,
  scope: ['profile', 'email']
}, function(accessToken, refreshToken, profile, done) {
  // Find or create user based on Google profile
  let user = users.find(u => u.email === profile.emails[0].value);
  
  if (!user) {
    // Create new patient user for Google login
    user = {
      id: users.length + 1,
      username: profile.emails[0].value.split('@')[0],
      email: profile.emails[0].value,
      role: 'patient',
      googleId: profile.id,
      attributes: {
        department: null,
        clearanceLevel: 'low',
        patientId: `PAT-${users.length + 1}`
      }
    };
    users.push(user);
  }
  
  return done(null, user);
}));

passport.serializeUser((user, done) => {
  done(null, user.id);
});

passport.deserializeUser((id, done) => {
  const user = users.find(u => u.id === id);
  done(null, user);
});

// ============================================
// HELPER FUNCTIONS
// ============================================

function generateAccessToken(user) {
  const payload = {
    id: user.id,
    username: user.username,
    role: user.role,
    email: user.email,
    attributes: user.attributes
  };
  
  return jwt.sign(payload, JWT_SECRET, {
    expiresIn: JWT_EXPIRES_IN,
    issuer: 'hospital-system'
  });
}

function generateRefreshToken(user) {
  const payload = {
    id: user.id,
    username: user.username,
    type: 'refresh'
  };
  
  return jwt.sign(payload, JWT_SECRET, {
    expiresIn: '7d',
    issuer: 'hospital-system'
  });
}

// ============================================
// AUTHENTICATION MIDDLEWARE
// ============================================

function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  
  if (!token) {
    return res.status(401).json({
      error: 'Access token required',
      message: 'Please provide a valid access token'
    });
  }
  
  jwt.verify(token, JWT_SECRET, (err, decoded) => {
    if (err) {
      if (err.name === 'TokenExpiredError') {
        return res.status(401).json({
          error: 'Token expired',
          message: 'Your access token has expired. Please refresh your token.'
        });
      }
      return res.status(403).json({
        error: 'Invalid token',
        message: 'The provided token is invalid'
      });
    }
    
    req.user = decoded;
    next();
  });
}

// ============================================
// RBAC MIDDLEWARE (Role-Based Access Control)
// ============================================

function authorizeRole(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ error: 'Unauthorized' });
    }
    
    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({
        error: 'Forbidden',
        message: `Access denied. Required role: ${allowedRoles.join(' or ')}`
      });
    }
    
    next();
  };
}

// ============================================
// ABAC MIDDLEWARE (Attribute-Based Access Control)
// ============================================

// Define classification levels
const classificationLevels = {
  'public': 1,
  'confidential': 2,
  'secret': 3
};

const clearanceLevels = {
  'low': 1,
  'medium': 2,
  'high': 3
};

// ABAC Policy: Can user access this medical record?
function canAccessMedicalRecord(user, record) {
  // Admin can access everything
  if (user.role === 'admin') return true;
  
  // Patient can only access their own records
  if (user.role === 'patient') {
    return record.patientName === user.username;
  }
  
  // Check clearance level (ABAC - Attribute Based)
  const userClearance = clearanceLevels[user.attributes.clearanceLevel] || 0;
  const recordClassification = classificationLevels[record.classification] || 0;
  
  if (userClearance < recordClassification) {
    return false;
  }
  
  // Doctor/Nurse can only access records in their department (ABAC - Attribute Based)
  if (user.role === 'doctor' || user.role === 'nurse') {
    return record.department === user.attributes.department;
  }
  
  return false;
}

// Combined RBAC + ABAC middleware
function checkMedicalRecordAccess(req, res, next) {
  const recordId = parseInt(req.params.id);
  const record = medicalRecords.find(r => r.id === recordId);
  
  if (!record) {
    return res.status(404).json({ error: 'Medical record not found' });
  }
  
  // Apply ABAC policies
  if (!canAccessMedicalRecord(req.user, record)) {
    return res.status(403).json({
      error: 'Forbidden',
      message: 'You do not have permission to access this medical record'
    });
  }
  
  req.record = record;
  next();
}

// ============================================
// AUTHENTICATION ROUTES
// ============================================

// Home/API Documentation
app.get('/', (req, res) => {
  res.json({
    message: 'Hospital Authorization System API',
    version: '1.0.0',
    authentication: {
      jwt: {
        register: 'POST /auth/register',
        login: 'POST /auth/login',
        refresh: 'POST /auth/refresh',
        logout: 'POST /auth/logout'
      },
      oauth: {
        googleLogin: 'GET /auth/google',
        callback: 'GET /auth/google/callback'
      }
    },
    endpoints: {
      medicalRecords: {
        list: 'GET /api/medical-records',
        create: 'POST /api/medical-records',
        view: 'GET /api/medical-records/:id',
        update: 'PUT /api/medical-records/:id',
        delete: 'DELETE /api/medical-records/:id'
      },
      appointments: {
        list: 'GET /api/appointments',
        create: 'POST /api/appointments',
        update: 'PUT /api/appointments/:id',
        cancel: 'DELETE /api/appointments/:id'
      },
      admin: {
        users: 'GET /api/admin/users',
        allRecords: 'GET /api/admin/all-records'
      }
    }
  });
});

// JWT Registration
app.post('/auth/register', async (req, res) => {
  try {
    const { username, password, email, role } = req.body;
    
    if (!username || !password || !email) {
      return res.status(400).json({
        error: 'Missing required fields',
        message: 'Username, password, and email are required'
      });
    }
    
    if (password.length < 6) {
      return res.status(400).json({
        error: 'Invalid password',
        message: 'Password must be at least 6 characters long'
      });
    }
    
    if (users.find(u => u.username === username)) {
      return res.status(409).json({
        error: 'User already exists',
        message: 'Username is already taken'
      });
    }
    
    const passwordHash = await bcrypt.hash(password, 10);
    
    const newUser = {
      id: users.length + 1,
      username,
      passwordHash,
      email,
      role: role || 'patient',
      attributes: {
        department: role === 'patient' ? null : req.body.department || 'General',
        clearanceLevel: role === 'admin' ? 'high' : (role === 'doctor' ? 'high' : (role === 'nurse' ? 'medium' : 'low')),
        patientId: role === 'patient' ? `PAT-${users.length + 1}` : null
      }
    };
    
    users.push(newUser);
    
    const accessToken = generateAccessToken(newUser);
    const refreshToken = generateRefreshToken(newUser);
    refreshTokens.add(refreshToken);
    
    res.status(201).json({
      message: 'User registered successfully',
      user: {
        id: newUser.id,
        username: newUser.username,
        email: newUser.email,
        role: newUser.role,
        attributes: newUser.attributes
      },
      accessToken,
      refreshToken
    });
  } catch (error) {
    res.status(500).json({
      error: 'Registration failed',
      message: error.message
    });
  }
});

// JWT Login
app.post('/auth/login', async (req, res) => {
  try {
    const { username, password } = req.body;
    
    if (!username || !password) {
      return res.status(400).json({
        error: 'Missing credentials',
        message: 'Username and password are required'
      });
    }
    
    const user = users.find(u => u.username === username);
    
    if (!user || !user.passwordHash) {
      return res.status(401).json({
        error: 'Invalid credentials',
        message: 'Username or password is incorrect'
      });
    }
    
    const isValidPassword = await bcrypt.compare(password, user.passwordHash);
    
    if (!isValidPassword) {
      return res.status(401).json({
        error: 'Invalid credentials',
        message: 'Username or password is incorrect'
      });
    }
    
    const accessToken = generateAccessToken(user);
    const refreshToken = generateRefreshToken(user);
    refreshTokens.add(refreshToken);
    
    res.json({
      message: 'Login successful',
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        role: user.role,
        attributes: user.attributes
      },
      accessToken,
      refreshToken
    });
  } catch (error) {
    res.status(500).json({
      error: 'Login failed',
      message: error.message
    });
  }
});

// Token Refresh
app.post('/auth/refresh', (req, res) => {
  const { refreshToken } = req.body;
  
  if (!refreshToken) {
    return res.status(401).json({
      error: 'Refresh token required'
    });
  }
  
  if (!refreshTokens.has(refreshToken)) {
    return res.status(403).json({
      error: 'Invalid refresh token'
    });
  }
  
  jwt.verify(refreshToken, JWT_SECRET, (err, decoded) => {
    if (err) {
      refreshTokens.delete(refreshToken);
      return res.status(403).json({
        error: 'Invalid refresh token'
      });
    }
    
    const user = users.find(u => u.id === decoded.id);
    
    if (!user) {
      refreshTokens.delete(refreshToken);
      return res.status(403).json({
        error: 'User not found'
      });
    }
    
    const accessToken = generateAccessToken(user);
    
    res.json({
      message: 'Token refreshed successfully',
      accessToken
    });
  });
});

// Logout
app.post('/auth/logout', (req, res) => {
  const { refreshToken } = req.body;
  
  if (refreshToken) {
    refreshTokens.delete(refreshToken);
  }
  
  res.json({
    message: 'Logged out successfully'
  });
});

// Google OAuth Routes
app.get('/auth/google',
  passport.authenticate('google', {
    scope: ['profile', 'email']
  })
);

app.get('/auth/google/callback',
  passport.authenticate('google', {
    failureRedirect: '/login-failed'
  }),
  (req, res) => {
    // Generate JWT tokens for the Google authenticated user
    const accessToken = generateAccessToken(req.user);
    const refreshToken = generateRefreshToken(req.user);
    refreshTokens.add(refreshToken);
    
    // Redirect to frontend with tokens (in production, use more secure method)
    res.redirect(`/oauth-success.html?access_token=${accessToken}&refresh_token=${refreshToken}`);
  }
);

// ============================================
// MEDICAL RECORDS API (Protected Routes)
// ============================================

// Get all accessible medical records (RBAC + ABAC)
app.get('/api/medical-records', authenticateToken, (req, res) => {
  // Filter records based on ABAC policies
  const accessibleRecords = medicalRecords.filter(record => 
    canAccessMedicalRecord(req.user, record)
  );
  
  res.json({
    records: accessibleRecords,
    total: accessibleRecords.length
  });
});

// Create new medical record (RBAC: Only doctors and nurses)
app.post('/api/medical-records', 
  authenticateToken, 
  authorizeRole('doctor', 'nurse', 'admin'),
  (req, res) => {
    const { patientName, diagnosis, treatment, classification } = req.body;
    
    if (!patientName || !diagnosis || !treatment) {
      return res.status(400).json({
        error: 'Missing required fields',
        message: 'Patient name, diagnosis, and treatment are required'
      });
    }
    
    const patient = users.find(u => u.username === patientName && u.role === 'patient');
    
    if (!patient) {
      return res.status(404).json({
        error: 'Patient not found'
      });
    }
    
    // ABAC: Doctors/Nurses can only create records for their department
    if (req.user.role !== 'admin' && req.body.department !== req.user.attributes.department) {
      return res.status(403).json({
        error: 'Forbidden',
        message: 'You can only create records for your department'
      });
    }
    
    const newRecord = {
      id: nextRecordId++,
      patientId: patient.id,
      patientName: patient.username,
      department: req.body.department || req.user.attributes.department,
      assignedDoctor: req.user.role === 'doctor' ? req.user.username : req.body.assignedDoctor,
      diagnosis,
      treatment,
      classification: classification || 'confidential',
      createdBy: req.user.username,
      createdAt: new Date()
    };
    
    medicalRecords.push(newRecord);
    
    res.status(201).json({
      message: 'Medical record created successfully',
      record: newRecord
    });
  }
);

// Get specific medical record (RBAC + ABAC combined)
app.get('/api/medical-records/:id',
  authenticateToken,
  checkMedicalRecordAccess,
  (req, res) => {
    res.json(req.record);
  }
);

// Update medical record (RBAC + ABAC combined)
app.put('/api/medical-records/:id',
  authenticateToken,
  authorizeRole('doctor', 'admin'),
  checkMedicalRecordAccess,
  (req, res) => {
    const { diagnosis, treatment, classification } = req.body;
    
    if (diagnosis) req.record.diagnosis = diagnosis;
    if (treatment) req.record.treatment = treatment;
    if (classification) req.record.classification = classification;
    
    res.json({
      message: 'Medical record updated successfully',
      record: req.record
    });
  }
);

// Delete medical record (RBAC + ABAC combined: Only admin from same department)
app.delete('/api/medical-records/:id',
  authenticateToken,
  authorizeRole('admin'),
  checkMedicalRecordAccess,
  (req, res) => {
    // Additional ABAC check: Admin must be from same department
    if (req.user.attributes.department !== 'Administration' && 
        req.record.department !== req.user.attributes.department) {
      return res.status(403).json({
        error: 'Forbidden',
        message: 'You can only delete records from your department'
      });
    }
    
    const index = medicalRecords.findIndex(r => r.id === req.record.id);
    medicalRecords.splice(index, 1);
    
    res.json({
      message: 'Medical record deleted successfully'
    });
  }
);

// ============================================
// APPOINTMENTS API
// ============================================

app.get('/api/appointments', authenticateToken, (req, res) => {
  let accessibleAppointments;
  
  if (req.user.role === 'admin') {
    accessibleAppointments = appointments;
  } else if (req.user.role === 'doctor') {
    accessibleAppointments = appointments.filter(a => a.doctorName === req.user.username);
  } else if (req.user.role === 'patient') {
    accessibleAppointments = appointments.filter(a => a.patientName === req.user.username);
  } else {
    accessibleAppointments = appointments.filter(a => a.department === req.user.attributes.department);
  }
  
  res.json({
    appointments: accessibleAppointments,
    total: accessibleAppointments.length
  });
});

app.post('/api/appointments',
  authenticateToken,
  (req, res) => {
    const { doctorName, department, date, time } = req.body;
    
    if (!doctorName || !date || !time) {
      return res.status(400).json({
        error: 'Missing required fields'
      });
    }
    
    const doctor = users.find(u => u.username === doctorName && u.role === 'doctor');
    
    if (!doctor) {
      return res.status(404).json({
        error: 'Doctor not found'
      });
    }
    
    const newAppointment = {
      id: nextAppointmentId++,
      patientId: req.user.id,
      patientName: req.user.username,
      doctorId: doctor.id,
      doctorName: doctor.username,
      department: department || doctor.attributes.department,
      date,
      time,
      status: 'scheduled'
    };
    
    appointments.push(newAppointment);
    
    res.status(201).json({
      message: 'Appointment created successfully',
      appointment: newAppointment
    });
  }
);

// ============================================
// ADMIN ROUTES (RBAC: Admin only)
// ============================================

app.get('/api/admin/users',
  authenticateToken,
  authorizeRole('admin'),
  (req, res) => {
    const userList = users.map(u => ({
      id: u.id,
      username: u.username,
      email: u.email,
      role: u.role,
      attributes: u.attributes
    }));
    
    res.json({
      users: userList,
      total: userList.length
    });
  }
);

app.get('/api/admin/all-records',
  authenticateToken,
  authorizeRole('admin'),
  (req, res) => {
    res.json({
      medicalRecords,
      appointments,
      totalRecords: medicalRecords.length,
      totalAppointments: appointments.length
    });
  }
);

// ============================================
// ERROR HANDLERS
// ============================================

app.use((req, res) => {
  res.status(404).json({
    error: 'Not Found',
    message: 'The requested endpoint does not exist'
  });
});

app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({
    error: 'Internal Server Error',
    message: process.env.NODE_ENV === 'development' ? err.message : 'Something went wrong'
  });
});

// ============================================
// SERVER STARTUP
// ============================================

const PORT = process.env.PORT || 3000;

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`\n🏥 Hospital Authorization System Server`);
    console.log(`📍 Running on http://localhost:${PORT}`);
    console.log(`\n👥 Test Credentials:`);
    console.log(`   Admin: admin / admin123`);
    console.log(`   Doctor: dr.smith / user123 (Cardiology)`);
    console.log(`   Doctor: dr.jones / user123 (Neurology)`);
    console.log(`   Nurse: nurse.mary / user123 (Cardiology)`);
    console.log(`   Patient: patient.john / user123`);
    console.log(`\n🔐 Features:`);
    console.log(`   ✓ JWT Authentication (username/password)`);
    console.log(`   ✓ OAuth 2.0 (Google Login)`);
    console.log(`   ✓ RBAC (Role-Based Access Control)`);
    console.log(`   ✓ ABAC (Attribute-Based Access Control)`);
    console.log(`   ✓ Combined RBAC + ABAC policies`);
    console.log(`\n📚 API Documentation: http://localhost:${PORT}`);
  });
}

module.exports = app;