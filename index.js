const express = require("express");
const cors = require("cors");
const mysql = require("mysql2");
const bodyParser = require("body-parser");
const session = require("express-session");
const path = require("path");
const multer = require("multer");
const bcrypt = require("bcryptjs");
require("dotenv").config();


const app = express();

// ----------- MIDDLEWARE -----------
app.use(cors({
  origin: process.env.CORS_ORIGIN,
  methods: ["GET", "POST", "PUT", "DELETE"],
  credentials: true
}));
app.use(bodyParser.json());
app.use(express.json());
app.use(session({
  secret: process.env.SESSION_SECRET,

  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 24 * 60 * 60 * 1000, secure: false }
}));

// ----------- MULTER CONFIGURATION FOR FILE UPLOADS -----------
const storage = multer.diskStorage({
  destination: function (req, file, cb) {
    cb(null, path.join(__dirname, 'uploads'));
  },
  filename: function (req, file, cb) {
    // Generate unique filename with timestamp
    const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
    cb(null, 'user-' + uniqueSuffix + path.extname(file.originalname));
  }
});

const upload = multer({
  storage: storage,
  limits: {
    fileSize: 5 * 1024 * 1024 // 5MB limit
  },
  fileFilter: function (req, file, cb) {
    // Check file type
    if (file.mimetype.startsWith('image/')) {
      cb(null, true);
    } else {
      cb(new Error('Only image files are allowed!'), false);
    }
  }
});

// ----------- DATABASE CONNECTION -----------
const db = mysql.createConnection({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASS,
  database: process.env.DB_NAME,

});
db.connect(err => {
  if (err) {
    console.error("DB connection failed:", err);
    process.exit(1);
  } else console.log("Connected to GuraNow database");
});
app.locals.db = db;

// ----------- STATIC FOLDER -----------
// Serve static files from uploads directory
app.use("/uploads", express.static(path.join(__dirname, "uploads")));

// ----------- AUTH ROUTES -----------
// User Registration - Fixed to match database schema
// Updated Registration Endpoint to match your database schema
app.post("/api/users/register", upload.single("profile_image"), async (req, res) => {
  try {
    console.log("Registration request body:", req.body);
    console.log("Uploaded file:", req.file);

    const { username, email, phone, password, role = "boss", district_id, bio = "" } = req.body;
    const profile_image = req.file ? req.file.filename : null;

    // Validation
    if (!username || !email || !password) {
      return res.status(400).json({ 
        success: false,
        error: "Username, email, and password are required" 
      });
    }

    if (password.length < 6) {
      return res.status(400).json({ 
        success: false,
        error: "Password must be at least 6 characters" 
      });
    }

    // Check if user exists
    db.query("SELECT id FROM users WHERE email = ? OR username = ?", [email, username], async (err, results) => {
      if (err) {
        console.error("Database query error:", err);
        return res.status(500).json({ 
          success: false,
          error: "Database error. Please try again." 
        });
      }
      
      if (results.length > 0) {
        // Check which field is duplicate
        db.query("SELECT email FROM users WHERE id = ?", [results[0].id], (checkErr, checkResults) => {
          if (checkErr) {
            return res.status(400).json({ 
              success: false,
              error: "Email or username already exists" 
            });
          }
          
          const errorMsg = checkResults[0]?.email === email 
            ? "Email already registered" 
            : "Username already taken";
          
          return res.status(400).json({ 
            success: false,
            error: errorMsg 
          });
        });
        return;
      }

      // Hash password
      const hashedPassword = await bcrypt.hash(password, 10);

      // Set status - sellers need approval
      let status = 'active';
      if (role === 'boss') {
        status = 'inactive';
      }

      // Insert user with correct column names matching your schema
      const sql = `
        INSERT INTO users 
          (username, email, phone, password, role, bio, status, boss_id, district_id, profile_image, created_at, updated_at) 
        VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, NOW(), NOW())
      `;

      const values = [
        username,
        email,
        phone || null,
        hashedPassword,
        role,
        bio || null,
        status,
        district_id || null,
        profile_image
      ];

      console.log("Executing SQL:", sql);
      console.log("With values:", values);

      db.query(sql, values, (err, result) => {
        if (err) {
          console.error("Registration database error:", err);
          return res.status(500).json({ 
            success: false,
            error: "Registration failed: " + err.message 
          });
        }

        // Get the newly created user
        db.query(
          "SELECT id, username, email, phone, role, bio, status, district_id, profile_image, created_at FROM users WHERE id = ?",
          [result.insertId],
          (fetchErr, userResults) => {
            if (fetchErr) {
              console.error("Error fetching created user:", fetchErr);
              // Still return success since user was created
              return res.status(201).json({
                success: true,
                message: status === 'pending'
                  ? "Registration successful! Account pending approval from administrator."
                  : "Registration successful! You can now log in After Admin approval.",
                user: {
                  id: result.insertId,
                  username,
                  email,
                  role,
                  status,
                  profile_image: profile_image ? `${req.protocol}://${req.get('host')}/uploads/${profile_image}` : null
                }
              });
            }

            const user = userResults[0];
            const responseUser = {
              ...user,
              profile_image: user.profile_image ? `${req.protocol}://${req.get('host')}/uploads/${user.profile_image}` : null
            };

            res.status(201).json({
              success: true,
              message: status === 'pending'
                ? "Registration successful! Account pending approval from administrator."
                : "Registration successful! You can now log in After Admin approval.",
              user: responseUser
            });
          }
        );
      });
    });
  } catch (error) {
    console.error("Registration error:", error);
    res.status(500).json({ 
      success: false,
      error: "Internal server error. Please try again later." 
    });
  }
});

// User Login
// Updated Login Endpoint - Fixed endpoint and column names
app.post("/api/users/login", (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ 
      success: false,
      error: "Email and password required" 
    });
  }

  db.query("SELECT * FROM users WHERE email = ?", [email], async (err, results) => {
    if (err) {
      console.error("Login database error:", err);
      return res.status(500).json({ 
        success: false,
        error: "Database error. Please try again." 
      });
    }
    
    if (results.length === 0) {
      return res.status(400).json({ 
        success: false,
        error: "Invalid email or password" 
      });
    }

    const user = results[0];

    // Check if user is active
    if (user.status !== 'active') {
      const message = user.status === 'pending' 
        ? "Account pending approval. Please contact administrator."
        : "Account is not active. Please contact administrator.";
      
      return res.status(400).json({ 
        success: false,
        error: message 
      });
    }

    const match = await bcrypt.compare(password, user.password);
    if (!match) {
      return res.status(400).json({ 
        success: false,
        error: "Invalid email or password" 
      });
    }

    // Set session - using correct column names from your schema
    req.session.user = {
      id: user.id,  // Changed from user_id to id
      username: user.username,
      role: user.role,
      email: user.email,
      phone: user.phone,
      bio: user.bio,
      district_id: user.district_id,
      status: user.status,
      profile_image: user.profile_image ? `${req.protocol}://${req.get('host')}/uploads/${user.profile_image}` : null
    };

    // Log the session for debugging
    // console.log("Session created for user:", req.session.user);

    res.json({
      success: true,
      message: "Login successful",
      user: req.session.user
    });
  });
});

// Get Current User
app.get("/api/current-user", (req, res) => {
  if (req.session.user) {
    res.json({ user: req.session.user });
  } else {
    res.json({ user: null });
  }
});

// ======================
// PROFILE ENDPOINTS
// ======================

// Get districts (for dropdown)
app.get("/api/districts", (req, res) => {
  db.query("SELECT id, district_name FROM locations WHERE status = 'active' ORDER BY district_name", (err, results) => {
    if (err) {
      console.error("Districts error:", err);
      return res.status(500).json({ error: "Failed to load districts" });
    }
    res.json({ districts: results });
  });
});

// Update profile image
app.post("/api/user/update-profile-image", upload.single('profile_image'), async (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ error: "Authentication required" });
  }

  try {
    const userId = req.session.user.id;
    
    if (!req.file) {
      return res.status(400).json({ error: "No image file uploaded" });
    }

    const filename = `profile_${userId}_${Date.now()}${path.extname(req.file.originalname)}`;
    const filePath = path.join(__dirname, '..', 'uploads', filename);

    // Move file to uploads directory
    await fs.rename(req.file.path, filePath);

    // Update database
    db.query("UPDATE users SET profile_image = ? WHERE id = ?", [filename, userId], (err, result) => {
      if (err) {
        console.error("Update profile image error:", err);
        return res.status(500).json({ error: "Failed to update profile image" });
      }

      // Update session
      req.session.user.profile_image = `${req.protocol}://${req.get('host')}/uploads/${filename}`;
      
      res.json({
        success: true,
        message: "Profile image updated",
        profile_image: req.session.user.profile_image
      });
    });
  } catch (error) {
    console.error("Profile image upload error:", error);
    res.status(500).json({ error: "Failed to upload image" });
  }
});

// Update profile
app.put("/api/user/profile", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ error: "Authentication required" });
  }

  const userId = req.session.user.id;
  const { username, email, phone, bio, district_id } = req.body;

  // Validate required fields
  if (!username || !email) {
    return res.status(400).json({ error: "Username and email are required" });
  }

  // Check if email already exists for another user
  db.query("SELECT id FROM users WHERE email = ? AND id != ?", [email, userId], (err, results) => {
    if (err) {
      console.error("Email check error:", err);
      return res.status(500).json({ error: "Database error" });
    }

    if (results.length > 0) {
      return res.status(400).json({ error: "Email already exists" });
    }

    // Update user
    db.query(
      "UPDATE users SET username = ?, email = ?, phone = ?, bio = ?, district_id = ?, updated_at = NOW() WHERE id = ?",
      [username, email, phone, bio, district_id, userId],
      (err, result) => {
        if (err) {
          console.error("Update profile error:", err);
          return res.status(500).json({ error: "Failed to update profile" });
        }

        // Get updated user data
        db.query("SELECT * FROM users WHERE id = ?", [userId], (err, results) => {
          if (err || results.length === 0) {
            return res.status(500).json({ error: "Failed to fetch updated profile" });
          }

          const user = results[0];
          
          // Update session
          req.session.user = {
            id: user.id,
            username: user.username,
            email: user.email,
            phone: user.phone,
            bio: user.bio,
            district_id: user.district_id,
            role: user.role,
            status: user.status,
            profile_image: user.profile_image ? `${req.protocol}://${req.get('host')}/uploads/${user.profile_image}` : null,
            created_at: user.created_at,
            updated_at: user.updated_at
          };

          res.json({
            success: true,
            message: "Profile updated successfully",
            user: req.session.user
          });
        });
      }
    );
  });
});

// Change password
app.put("/api/user/change-password", async (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ error: "Authentication required" });
  }

  const userId = req.session.user.id;
  const { current_password, new_password } = req.body;

  if (!current_password || !new_password) {
    return res.status(400).json({ error: "Current and new passwords are required" });
  }

  if (new_password.length < 6) {
    return res.status(400).json({ error: "New password must be at least 6 characters" });
  }

  try {
    // Get current password hash
    db.query("SELECT password FROM users WHERE id = ?", [userId], async (err, results) => {
      if (err || results.length === 0) {
        return res.status(500).json({ error: "Database error" });
      }

      const user = results[0];
      
      // Verify current password
      const match = await bcrypt.compare(current_password, user.password);
      if (!match) {
        return res.status(400).json({ error: "Current password is incorrect" });
      }

      // Hash new password
      const salt = await bcrypt.genSalt(10);
      const hashedPassword = await bcrypt.hash(new_password, salt);

      // Update password
      db.query("UPDATE users SET password = ?, updated_at = NOW() WHERE id = ?", [hashedPassword, userId], (err, result) => {
        if (err) {
          console.error("Password update error:", err);
          return res.status(500).json({ error: "Failed to change password" });
        }

        res.json({
          success: true,
          message: "Password changed successfully"
        });
      });
    });
  } catch (error) {
    console.error("Change password error:", error);
    res.status(500).json({ error: "Failed to change password" });
  }
});

// Logout
app.post("/api/logout", (req, res) => {
  req.session.destroy(err => {
    if (err) return res.status(500).json({ error: "Logout failed" });
    res.clearCookie("connect.sid"); // clear session cookie
    res.json({ success: true });
  });
});

// Get all locations
app.get("/api/locationsall", (req, res) => {
  db.query("SELECT id, district_name FROM locations WHERE status = 'active'", (err, results) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ locations: results });
  });
});

// =====================
// Get all businesses for logged-in boss
// =====================
app.get("/api/boss/business", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({
      success: false,
      error: "Access denied. Boss role required.",
    });
  }

  const bossId = req.session.user.id;

  const query = `
    SELECT b.*, l.district_name
    FROM businesses b
    LEFT JOIN locations l ON b.district_id = l.id
    WHERE b.boss_id = ?
    ORDER BY b.created_at DESC
  `;

  db.query(query, [bossId], (err, results) => {
    if (err) {
      console.error("Error fetching businesses:", err);
      return res.status(500).json({ success: false, error: "Database error" });
    }

    res.json({
      success: true,
      businesses: results,
    });
  });
});

// =====================
// Create a new business
// =====================
app.post("/api/businesses", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ success: false, error: "Access denied" });
  }

  const bossId = req.session.user.id;
  const { district_id, name, tax_id, address } = req.body;

  const query = `
    INSERT INTO businesses (district_id, boss_id, name, tax_id, address, created_at)
    VALUES (?, ?, ?, ?, ?, NOW())
  `;

  db.query(query, [district_id, bossId, name, tax_id, address], (err, result) => {
    if (err) {
      console.error("Error creating business:", err);
      return res.status(500).json({ success: false, error: err.message });
    }

    res.json({
      success: true,
      message: "Business created successfully",
      businessId: result.insertId,
    });
  });
});

// =====================
// Update a business
// =====================
app.put("/api/businesses/:id", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ success: false, error: "Access denied" });
  }

  const bossId = req.session.user.id;
  const businessId = req.params.id;
  const { district_id, name, tax_id, address } = req.body;

  const query = `
    UPDATE businesses
    SET district_id = ?, name = ?, tax_id = ?, address = ?
    WHERE id = ? AND boss_id = ?
  `;

  db.query(query, [district_id, name, tax_id, address, businessId, bossId], (err, result) => {
    if (err) {
      console.error("Error updating business:", err);
      return res.status(500).json({ success: false, error: err.message });
    }

    if (result.affectedRows === 0) {
      return res.status(404).json({ success: false, error: "Business not found or not yours" });
    }

    res.json({ success: true, message: "Business updated successfully" });
  });
});

// =====================
// Delete a business
// =====================
app.delete("/api/businesses/:id", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ success: false, error: "Access denied" });
  }

  const bossId = req.session.user.id;
  const businessId = req.params.id;

  const query = `DELETE FROM businesses WHERE id = ? AND boss_id = ?`;

  db.query(query, [businessId, bossId], (err, result) => {
    if (err) {
      console.error("Error deleting business:", err);
      return res.status(500).json({ success: false, error: err.message });
    }

    if (result.affectedRows === 0) {
      return res.status(404).json({ success: false, error: "Business not found or not yours" });
    }

    res.json({ success: true, message: "Business deleted successfully" });
  });
});

// =====================
// STORES API ROUTES (BOSS) - UPDATED WITH SELLER ASSIGNMENT
// =====================

// Create a new store
app.post("/api/boss/stores", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ error: "Access denied. Boss role required." });
  }

  const boss_id = req.session.user.id;
  const { location_id, name, code, address, phone, seller_id, status } = req.body;

  // Validate required fields
  if (!location_id || !name || !address || !phone) {
    return res.status(400).json({ error: "Missing required fields: location, name, address, and phone are required" });
  }

  // Validate phone format
  const phoneRegex = /^[0-9]{10,15}$/;
  if (!phoneRegex.test(phone.replace(/\D/g, ''))) {
    return res.status(400).json({ error: "Invalid phone number. Please enter 10-15 digits." });
  }

  // If seller_id is provided, verify it belongs to the boss
  if (seller_id) {
    const verifySellerQuery = "SELECT id FROM users WHERE id = ? AND boss_id = ? AND role = 'seller'";
    db.query(verifySellerQuery, [seller_id, boss_id], (err, sellerResults) => {
      if (err) {
        console.error("Database error:", err);
        return res.status(500).json({ error: "Database error. Please try again." });
      }
      
      if (sellerResults.length === 0) {
        return res.status(400).json({ error: "Invalid seller selected. Seller must belong to your account." });
      }

      createStore();
    });
  } else {
    createStore();
  }

  function createStore() {
    const query = `
      INSERT INTO stores (boss_id, location_id, name, code, address, phone, seller_id, status, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, NOW())
    `;

    db.query(
      query,
      [boss_id, location_id, name, code || null, address, phone, seller_id || null, status || "active"],
      (err, result) => {
        if (err) {
          console.error("Database error:", err);
          return res.status(500).json({ error: "Failed to create store. Please try again." });
        }
        res.json({ 
          success: true,
          message: "Store created successfully", 
          storeId: result.insertId 
        });
      }
    );
  }
});

// Get all stores for logged-in boss (with seller info)
app.get("/api/boss/stores", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ error: "Access denied. Boss role required." });
  }

  const bossId = req.session.user.id;
  
  // Get stores with location and seller information
  const query = `
    SELECT 
      s.*,
      l.district_name,
      u.username as seller_name,
      u.email as seller_email
    FROM stores s
    LEFT JOIN locations l ON s.location_id = l.id
    LEFT JOIN users u ON s.seller_id = u.id
    WHERE s.boss_id = ?
    ORDER BY s.created_at DESC
  `;

  db.query(query, [bossId], (err, results) => {
    if (err) {
      console.error("Database error:", err);
      return res.status(500).json({ error: "Failed to fetch stores. Please try again." });
    }
    res.json({ stores: results });
  });
});

// Update a store
app.put("/api/boss/stores/:id", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ error: "Access denied. Boss role required." });
  }

  const storeId = req.params.id;
  const boss_id = req.session.user.id;
  const { location_id, name, code, address, phone, seller_id, status } = req.body;

  // Validate required fields
  if (!location_id || !name || !address || !phone) {
    return res.status(400).json({ error: "Missing required fields: location, name, address, and phone are required" });
  }

  // Validate phone format
  const phoneRegex = /^[0-9]{10,15}$/;
  if (!phoneRegex.test(phone.replace(/\D/g, ''))) {
    return res.status(400).json({ error: "Invalid phone number. Please enter 10-15 digits." });
  }

  // First check if store exists and belongs to boss
  const checkQuery = "SELECT id FROM stores WHERE id = ? AND boss_id = ?";
  
  db.query(checkQuery, [storeId, boss_id], (err, checkResults) => {
    if (err) {
      console.error("Database error:", err);
      return res.status(500).json({ error: "Database error. Please try again." });
    }
    
    if (checkResults.length === 0) {
      return res.status(404).json({ error: "Store not found or access denied" });
    }

    // If seller_id is provided, verify it belongs to the boss
    if (seller_id) {
      const verifySellerQuery = "SELECT id FROM users WHERE id = ? AND boss_id = ? AND role = 'seller'";
      db.query(verifySellerQuery, [seller_id, boss_id], (err, sellerResults) => {
        if (err) {
          console.error("Database error:", err);
          return res.status(500).json({ error: "Database error. Please try again." });
        }
        
        if (sellerResults.length === 0) {
          return res.status(400).json({ error: "Invalid seller selected. Seller must belong to your account." });
        }

        updateStore();
      });
    } else {
      updateStore();
    }

    function updateStore() {
      const updateQuery = `
        UPDATE stores
        SET location_id = ?, name = ?, code = ?, address = ?, phone = ?, seller_id = ?, status = ?
        WHERE id = ? AND boss_id = ?
      `;

      db.query(
        updateQuery,
        [location_id, name, code || null, address, phone, seller_id || null, status || "active", storeId, boss_id],
        (err, result) => {
          if (err) {
            console.error("Database error:", err);
            return res.status(500).json({ error: "Failed to update store. Please try again." });
          }
          if (result.affectedRows === 0) {
            return res.status(404).json({ error: "Store not found or access denied" });
          }
          res.json({ 
            success: true,
            message: "Store updated successfully" 
          });
        }
      );
    }
  });
});

// Delete a store
app.delete("/api/boss/stores/:id", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ error: "Access denied. Boss role required." });
  }

  const storeId = req.params.id;
  const boss_id = req.session.user.id;

  // Check if store exists and belongs to boss
  const checkQuery = "SELECT id FROM stores WHERE id = ? AND boss_id = ?";
  
  db.query(checkQuery, [storeId, boss_id], (err, checkResults) => {
    if (err) {
      console.error("Database error:", err);
      return res.status(500).json({ error: "Database error. Please try again." });
    }
    
    if (checkResults.length === 0) {
      return res.status(404).json({ error: "Store not found or access denied" });
    }

    // Check if store has any products
    const productQuery = "SELECT COUNT(*) as product_count FROM products WHERE store_id = ?";
    
    db.query(productQuery, [storeId], (err, productResults) => {
      if (err) {
        console.error("Database error:", err);
        return res.status(500).json({ error: "Database error. Please try again." });
      }
      
      if (productResults[0].product_count > 0) {
        return res.status(400).json({ 
          error: "Cannot delete store. It has associated products. Delete the products first." 
        });
      }

      // Delete the store
      const deleteQuery = "DELETE FROM stores WHERE id = ? AND boss_id = ?";
      
      db.query(
        deleteQuery,
        [storeId, boss_id],
        (err, result) => {
          if (err) {
            console.error("Database error:", err);
            return res.status(500).json({ error: "Failed to delete store. Please try again." });
          }
          if (result.affectedRows === 0) {
            return res.status(404).json({ error: "Store not found or access denied" });
          }
          res.json({ 
            success: true,
            message: "Store deleted successfully" 
          });
        }
      );
    });
  });
});
// =====================
// PRODUCTS API ROUTES
// =====================

// Get all products for boss (with store and category info)
app.get("/api/boss/products", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ error: "Unauthorized" });
  }

  const bossId = req.session.user.id;

  const sql = `
    SELECT 
      p.*,
      c.name AS category_name,
      s.name AS store_name
    FROM products p
    LEFT JOIN categories c ON p.category_id = c.id
    JOIN stores s ON p.store_id = s.id
    WHERE s.boss_id = ?
    ORDER BY p.created_at DESC
  `;

  db.query(sql, [bossId], (err, results) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ products: results });
  });
});

// Add new product
app.post("/api/boss/products", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ error: "Unauthorized" });
  }

  const {
    store_id,
    category_id,
    product_code,
    name,
    description,
    unit,
    cost_price,
    selling_price,
    current_stock,
    min_stock_level,
    max_stock_level,
    status
  } = req.body;

  // Validate required fields
  if (!store_id || !category_id || !product_code || !name) {
    return res.status(400).json({ error: "Missing required fields" });
  }

  const sql = `
    INSERT INTO products (
      store_id, category_id, product_code, name, description, unit,
      cost_price, selling_price, current_stock,
      min_stock_level, max_stock_level, status,
      created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW(), NOW())
  `;

  db.query(
    sql,
    [
      store_id,
      category_id,
      product_code,
      name,
      description || "",
      unit || "",
      cost_price || 0,
      selling_price || 0,
      current_stock || 0,
      min_stock_level || 10,
      max_stock_level || 100,
      status || "active"
    ],
    (err, result) => {
      if (err) return res.status(500).json({ error: err.message });
      res.json({ 
        success: true, 
        message: "Product added successfully",
        productId: result.insertId 
      });
    }
  );
});

// Update product
app.put("/api/boss/products/:id", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ error: "Unauthorized" });
  }

  const productId = req.params.id;
  const {
    store_id,
    category_id,
    product_code,
    name,
    description,
    unit,
    cost_price,
    selling_price,
    current_stock,
    min_stock_level,
    max_stock_level,
    status
  } = req.body;

  // Validate required fields
  if (!store_id || !category_id || !product_code || !name) {
    return res.status(400).json({ error: "Missing required fields" });
  }

  const sql = `
    UPDATE products SET
      store_id = ?,
      category_id = ?,
      product_code = ?,
      name = ?,
      description = ?,
      unit = ?,
      cost_price = ?,
      selling_price = ?,
      current_stock = ?,
      min_stock_level = ?,
      max_stock_level = ?,
      status = ?,
      updated_at = NOW()
    WHERE id = ?
  `;

  db.query(
    sql,
    [
      store_id,
      category_id,
      product_code,
      name,
      description || "",
      unit || "",
      cost_price || 0,
      selling_price || 0,
      current_stock || 0,
      min_stock_level || 10,
      max_stock_level || 100,
      status || "active",
      productId
    ],
    (err) => {
      if (err) return res.status(500).json({ error: err.message });
      res.json({ success: true, message: "Product updated successfully" });
    }
  );
});

// Delete product
app.delete("/api/boss/products/:id", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ error: "Unauthorized" });
  }

  const productId = req.params.id;

  const sql = "DELETE FROM products WHERE id = ?";
  
  db.query(sql, [productId], (err) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ success: true, message: "Product deleted successfully" });
  });
});

// =====================
// STORES API ROUTES
// =====================

// Get all stores for boss
app.get("/api/boss/stores", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ error: "Unauthorized" });
  }

  const bossId = req.session.user.id;

  const sql = "SELECT * FROM stores WHERE boss_id = ? ORDER BY name";
  
  db.query(sql, [bossId], (err, results) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ stores: results });
  });
});

// =====================
// CATEGORIES API ROUTES
// =====================

// Get all categories for boss
app.get("/api/boss/categories", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ error: "Unauthorized" });
  }

  const bossId = req.session.user.id;

  const sql = "SELECT * FROM categories WHERE boss_id = ? ORDER BY name";
  
  db.query(sql, [bossId], (err, results) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ categories: results });
  });
});

// =====================
// SELLERS API ROUTES (BOSS)
// =====================

// Get all sellers for logged-in boss
app.get("/api/boss/sellers", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ error: "Access denied. Boss role required." });
  }

  const bossId = req.session.user.id;
  
  const query = `
    SELECT 
      u.*,
      l.district_name
    FROM users u
    LEFT JOIN locations l ON u.district_id = l.id
    WHERE u.boss_id = ? AND u.role = 'seller'
    ORDER BY u.created_at DESC
  `;

  db.query(query, [bossId], (err, results) => {
    if (err) {
      console.error("Database error:", err);
      return res.status(500).json({ error: "Failed to fetch sellers. Please try again." });
    }
    res.json({ sellers: results });
  });
});

// Add a new seller
app.post("/api/boss/sellers", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ error: "Access denied. Boss role required." });
  }

  const bossId = req.session.user.id;
  const {
    username,
    email,
    phone,
    password,
    district_id,
    bio,
    status
  } = req.body;

  // Validate required fields
  if (!username || !email || !phone || !password || !district_id) {
    return res.status(400).json({ error: "Missing required fields: username, email, phone, password, and location are required" });
  }

  // Check if email already exists
  const checkEmailQuery = "SELECT id FROM users WHERE email = ?";
  db.query(checkEmailQuery, [email], (err, emailResults) => {
    if (err) {
      console.error("Database error:", err);
      return res.status(500).json({ error: "Database error. Please try again." });
    }
    
    if (emailResults.length > 0) {
      return res.status(400).json({ error: "Email already exists" });
    }

    // Check if username already exists
    const checkUsernameQuery = "SELECT id FROM users WHERE username = ?";
    db.query(checkUsernameQuery, [username], (err, usernameResults) => {
      if (err) {
        console.error("Database error:", err);
        return res.status(500).json({ error: "Database error. Please try again." });
      }
      
      if (usernameResults.length > 0) {
        return res.status(400).json({ error: "Username already exists" });
      }

      // Hash the password
      bcrypt.hash(password, 10, (err, hashedPassword) => {
        if (err) {
          console.error("Password hash error:", err);
          return res.status(500).json({ error: "Failed to process password" });
        }

        const insertQuery = `
          INSERT INTO users (
            username, email, phone, password, role, district_id, 
            boss_id, bio, status, created_at, updated_at
          ) VALUES (?, ?, ?, ?, 'seller', ?, ?, ?, ?, NOW(), NOW())
        `;

        db.query(
          insertQuery,
          [
            username,
            email,
            phone,
            hashedPassword,
            district_id,
            bossId,
            bio || "",
            status || "active"
          ],
          (err, result) => {
            if (err) {
              console.error("Database error:", err);
              return res.status(500).json({ error: "Failed to create seller. Please try again." });
            }
            res.json({ 
              success: true,
              message: "Seller created successfully", 
              sellerId: result.insertId 
            });
          }
        );
      });
    });
  });
});

// Update a seller
app.put("/api/boss/sellers/:id", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ error: "Access denied. Boss role required." });
  }

  const sellerId = req.params.id;
  const bossId = req.session.user.id;
  const {
    username,
    email,
    phone,
    password,
    district_id,
    bio,
    status
  } = req.body;

  // Validate required fields
  if (!username || !email || !phone || !district_id) {
    return res.status(400).json({ error: "Missing required fields: username, email, phone, and location are required" });
  }

  // First check if seller exists and belongs to boss
  const checkQuery = "SELECT id, email, username FROM users WHERE id = ? AND boss_id = ? AND role = 'seller'";
  
  db.query(checkQuery, [sellerId, bossId], (err, checkResults) => {
    if (err) {
      console.error("Database error:", err);
      return res.status(500).json({ error: "Database error. Please try again." });
    }
    
    if (checkResults.length === 0) {
      return res.status(404).json({ error: "Seller not found or access denied" });
    }

    const currentSeller = checkResults[0];

    // Check if email already exists (excluding current seller)
    const checkEmailQuery = "SELECT id FROM users WHERE email = ? AND id != ?";
    db.query(checkEmailQuery, [email, sellerId], (err, emailResults) => {
      if (err) {
        console.error("Database error:", err);
        return res.status(500).json({ error: "Database error. Please try again." });
      }
      
      if (emailResults.length > 0) {
        return res.status(400).json({ error: "Email already exists" });
      }

      // Check if username already exists (excluding current seller)
      const checkUsernameQuery = "SELECT id FROM users WHERE username = ? AND id != ?";
      db.query(checkUsernameQuery, [username, sellerId], (err, usernameResults) => {
        if (err) {
          console.error("Database error:", err);
          return res.status(500).json({ error: "Database error. Please try again." });
        }
        
        if (usernameResults.length > 0) {
          return res.status(400).json({ error: "Username already exists" });
        }

        // If password is provided, hash it
        const updatePassword = async () => {
          if (password) {
            return await bcrypt.hash(password, 10);
          }
          return null;
        };

        updatePassword().then(hashedPassword => {
          let updateQuery;
          let queryParams;
          
          if (hashedPassword) {
            updateQuery = `
              UPDATE users SET
                username = ?, email = ?, phone = ?, password = ?, district_id = ?,
                bio = ?, status = ?, updated_at = NOW()
              WHERE id = ? AND boss_id = ? AND role = 'seller'
            `;
            queryParams = [
              username,
              email,
              phone,
              hashedPassword,
              district_id,
              bio || "",
              status || "active",
              sellerId,
              bossId
            ];
          } else {
            updateQuery = `
              UPDATE users SET
                username = ?, email = ?, phone = ?, district_id = ?,
                bio = ?, status = ?, updated_at = NOW()
              WHERE id = ? AND boss_id = ? AND role = 'seller'
            `;
            queryParams = [
              username,
              email,
              phone,
              district_id,
              bio || "",
              status || "active",
              sellerId,
              bossId
            ];
          }

          db.query(updateQuery, queryParams, (err, result) => {
            if (err) {
              console.error("Database error:", err);
              return res.status(500).json({ error: "Failed to update seller. Please try again." });
            }
            if (result.affectedRows === 0) {
              return res.status(404).json({ error: "Seller not found or access denied" });
            }
            res.json({ 
              success: true,
              message: "Seller updated successfully" 
            });
          });
        }).catch(err => {
          console.error("Password hash error:", err);
          return res.status(500).json({ error: "Failed to process password" });
        });
      });
    });
  });
});

// Delete a seller
app.delete("/api/boss/sellers/:id", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ error: "Access denied. Boss role required." });
  }

  const sellerId = req.params.id;
  const bossId = req.session.user.id;

  // Check if seller exists and belongs to boss
  const checkQuery = "SELECT id FROM users WHERE id = ? AND boss_id = ? AND role = 'seller'";
  
  db.query(checkQuery, [sellerId, bossId], (err, checkResults) => {
    if (err) {
      console.error("Database error:", err);
      return res.status(500).json({ error: "Database error. Please try again." });
    }
    
    if (checkResults.length === 0) {
      return res.status(404).json({ error: "Seller not found or access denied" });
    }

    // Delete the seller
    const deleteQuery = "DELETE FROM users WHERE id = ? AND boss_id = ? AND role = 'seller'";
    
    db.query(deleteQuery, [sellerId, bossId], (err, result) => {
      if (err) {
        console.error("Database error:", err);
        return res.status(500).json({ error: "Failed to delete seller. Please try again." });
      }
      if (result.affectedRows === 0) {
        return res.status(404).json({ error: "Seller not found or access denied" });
      }
      res.json({ 
        success: true,
        message: "Seller deleted successfully" 
      });
    });
  });
});

// ======================
// BOSS SALES PERFORMANCE ENDPOINTS
// ======================

// Get all sales with filters
app.get("/api/boss/sales", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ error: "Authentication required" });
  }

  const userId = req.session.user.id;
  const userRole = req.session.user.role;
  
  if (userRole !== 'boss') {
    return res.status(403).json({ error: "Unauthorized access" });
  }

  const { storeId, sellerId, startDate, endDate, page = 1, limit = 10 } = req.query;
  const offset = (page - 1) * limit;

  // Build WHERE conditions
  let whereConditions = ["st.boss_id = ?"];
  let queryParams = [userId];
  
  if (storeId && storeId !== "all") {
    whereConditions.push("s.store_id = ?");
    queryParams.push(storeId);
  }
  
  if (sellerId && sellerId !== "all") {
    whereConditions.push("s.seller_id = ?");
    queryParams.push(sellerId);
  }
  
  if (startDate) {
    whereConditions.push("DATE(s.created_at) >= ?");
    queryParams.push(startDate);
  }
  
  if (endDate) {
    whereConditions.push("DATE(s.created_at) <= ?");
    queryParams.push(endDate);
  }
  
  const whereClause = whereConditions.length > 0 ? `WHERE ${whereConditions.join(" AND ")}` : "";
  
  // Count query for pagination
  const countQuery = `
    SELECT COUNT(*) as total
    FROM sales s
    INNER JOIN stores st ON s.store_id = st.id
    ${whereClause}
  `;
  
  // Main data query
  const dataQuery = `
    SELECT 
      s.id,
      s.sale_number,
      s.store_id,
      s.seller_id,
      s.total_items,
      s.subtotal,
      s.discount_amount,
      s.tax_amount,
      s.total_amount,
      s.payment_method,
      s.payment_status,
      s.customer_name,
      s.customer_phone,
      s.created_at,
      st.name as store_name,
      u.username as seller_name
    FROM sales s
    INNER JOIN stores st ON s.store_id = st.id
    LEFT JOIN users u ON s.seller_id = u.id
    ${whereClause}
    ORDER BY s.created_at DESC
    LIMIT ? OFFSET ?
  `;
  
  db.query(countQuery, queryParams, (err, countResults) => {
    if (err) {
      console.error("Sales count error:", err);
      return res.status(500).json({ error: "Failed to fetch sales count" });
    }
    
    const total = countResults[0]?.total || 0;
    
    db.query(dataQuery, [...queryParams, parseInt(limit), parseInt(offset)], (err, salesResults) => {
      if (err) {
        console.error("Sales query error:", err);
        return res.status(500).json({ error: "Failed to fetch sales" });
      }
      
      res.json({
        success: true,
        sales: salesResults,
        total: total,
        page: parseInt(page),
        totalPages: Math.ceil(total / limit)
      });
    });
  });
});

// Get sales by store (performance analysis)
app.get("/api/boss/sales-by-store", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ error: "Authentication required" });
  }

  const userId = req.session.user.id;
  const userRole = req.session.user.role;
  
  if (userRole !== 'boss') {
    return res.status(403).json({ error: "Unauthorized access" });
  }

  const { startDate, endDate } = req.query;

  // Build WHERE conditions
  let whereConditions = ["st.boss_id = ?"];
  let queryParams = [userId];
  
  if (startDate) {
    whereConditions.push("DATE(s.created_at) >= ?");
    queryParams.push(startDate);
  }
  
  if (endDate) {
    whereConditions.push("DATE(s.created_at) <= ?");
    queryParams.push(endDate);
  }
  
  const whereClause = whereConditions.length > 0 ? `WHERE ${whereConditions.join(" AND ")}` : "";
  
  const query = `
    SELECT 
      st.id as store_id,
      st.name as store_name,
      st.code as store_code,
      COUNT(s.id) as total_sales,
      COALESCE(SUM(s.total_amount), 0) as total_revenue,
      COALESCE(AVG(s.total_amount), 0) as avg_sale_value,
      COALESCE(SUM(s.total_items), 0) as total_items_sold,
      SUM(CASE WHEN s.payment_status = 'paid' THEN 1 ELSE 0 END) as completed_sales,
      SUM(CASE WHEN s.payment_status = 'pending' THEN 1 ELSE 0 END) as pending_sales
    FROM stores st
    LEFT JOIN sales s ON st.id = s.store_id
    ${whereClause}
    GROUP BY st.id, st.name, st.code
    ORDER BY total_revenue DESC
  `;
  
  db.query(query, queryParams, (err, results) => {
    if (err) {
      console.error("Sales by store error:", err);
      return res.status(500).json({ error: "Failed to fetch store performance" });
    }
    
    res.json({
      success: true,
      data: results
    });
  });
});

// Get sales by seller (performance analysis)
app.get("/api/boss/sales-by-seller", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ error: "Authentication required" });
  }

  const userId = req.session.user.id;
  const userRole = req.session.user.role;
  
  if (userRole !== 'boss') {
    return res.status(403).json({ error: "Unauthorized access" });
  }

  const { storeId, startDate, endDate } = req.query;

  // Build WHERE conditions
  let whereConditions = ["st.boss_id = ?"];
  let queryParams = [userId];
  
  if (storeId && storeId !== "all") {
    whereConditions.push("s.store_id = ?");
    queryParams.push(storeId);
  }
  
  if (startDate) {
    whereConditions.push("DATE(s.created_at) >= ?");
    queryParams.push(startDate);
  }
  
  if (endDate) {
    whereConditions.push("DATE(s.created_at) <= ?");
    queryParams.push(endDate);
  }
  
  const whereClause = whereConditions.length > 0 ? `WHERE ${whereConditions.join(" AND ")}` : "";
  
  const query = `
    SELECT 
      u.id as seller_id,
      u.username as seller_name,
      u.email as seller_email,
      u.phone as seller_phone,
      st.name as store_name,
      COUNT(s.id) as total_sales,
      COALESCE(SUM(s.total_amount), 0) as total_revenue,
      COALESCE(AVG(s.total_amount), 0) as avg_sale_value,
      COALESCE(SUM(s.total_items), 0) as total_items_sold,
      SUM(CASE WHEN s.payment_status = 'paid' THEN 1 ELSE 0 END) as completed_sales,
      SUM(CASE WHEN s.payment_status = 'pending' THEN 1 ELSE 0 END) as pending_sales
    FROM users u
    LEFT JOIN sales s ON u.id = s.seller_id
    LEFT JOIN stores st ON s.store_id = st.id
    ${whereClause}
    GROUP BY u.id, u.username, u.email, u.phone, st.name
    HAVING total_sales > 0
    ORDER BY total_revenue DESC
  `;
  
  db.query(query, queryParams, (err, results) => {
    if (err) {
      console.error("Sales by seller error:", err);
      return res.status(500).json({ error: "Failed to fetch seller performance" });
    }
    
    res.json({
      success: true,
      data: results
    });
  });
});

// Get sales statistics
app.get("/api/boss/sales-stats", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ error: "Authentication required" });
  }

  const userId = req.session.user.id;
  const userRole = req.session.user.role;
  
  if (userRole !== 'boss') {
    return res.status(403).json({ error: "Unauthorized access" });
  }

  const { storeId, sellerId, startDate, endDate } = req.query;

  // Build WHERE conditions for main stats
  let whereConditions = ["st.boss_id = ?"];
  let queryParams = [userId];
  
  if (storeId && storeId !== "all") {
    whereConditions.push("s.store_id = ?");
    queryParams.push(storeId);
  }
  
  if (sellerId && sellerId !== "all") {
    whereConditions.push("s.seller_id = ?");
    queryParams.push(sellerId);
  }
  
  if (startDate) {
    whereConditions.push("DATE(s.created_at) >= ?");
    queryParams.push(startDate);
  }
  
  if (endDate) {
    whereConditions.push("DATE(s.created_at) <= ?");
    queryParams.push(endDate);
  }
  
  const whereClause = whereConditions.length > 0 ? `WHERE ${whereConditions.join(" AND ")}` : "";
  
  // Get main statistics
  const statsQuery = `
    SELECT 
      COUNT(*) as totalSales,
      COALESCE(SUM(s.total_amount), 0) as totalRevenue,
      COALESCE(AVG(s.total_amount), 0) as avgSaleValue,
      COALESCE(SUM(s.total_items), 0) as totalItems
    FROM sales s
    INNER JOIN stores st ON s.store_id = st.id
    ${whereClause}
  `;
  
  db.query(statsQuery, queryParams, (err, statsResults) => {
    if (err) {
      console.error("Stats query error:", err);
      return res.status(500).json({ error: "Failed to fetch statistics" });
    }
    
    const stats = statsResults[0] || {};
    
    // Get top store by revenue
    const topStoreQuery = `
      SELECT 
        st.name,
        COALESCE(SUM(s.total_amount), 0) as revenue
      FROM stores st
      LEFT JOIN sales s ON st.id = s.store_id
      WHERE st.boss_id = ?
      ${storeId && storeId !== "all" ? "AND st.id = ?" : ""}
      ${startDate ? "AND DATE(s.created_at) >= ?" : ""}
      ${endDate ? "AND DATE(s.created_at) <= ?" : ""}
      GROUP BY st.id, st.name
      ORDER BY revenue DESC
      LIMIT 1
    `;
    
    // Get top seller by sales count
    const topSellerQuery = `
      SELECT 
        u.username as name,
        COUNT(s.id) as sales,
        COALESCE(SUM(s.total_amount), 0) as revenue
      FROM users u
      LEFT JOIN sales s ON u.id = s.seller_id
      LEFT JOIN stores st ON s.store_id = st.id
      WHERE u.boss_id = ? AND u.role = 'seller'
      ${storeId && storeId !== "all" ? "AND s.store_id = ?" : ""}
      ${startDate ? "AND DATE(s.created_at) >= ?" : ""}
      ${endDate ? "AND DATE(s.created_at) <= ?" : ""}
      GROUP BY u.id, u.username
      ORDER BY sales DESC
      LIMIT 1
    `;
    
    // Prepare parameters for top store query
    const topStoreParams = [userId];
    if (storeId && storeId !== "all") topStoreParams.push(storeId);
    if (startDate) topStoreParams.push(startDate);
    if (endDate) topStoreParams.push(endDate);
    
    // Prepare parameters for top seller query
    const topSellerParams = [userId];
    if (storeId && storeId !== "all") topSellerParams.push(storeId);
    if (startDate) topSellerParams.push(startDate);
    if (endDate) topSellerParams.push(endDate);
    
    db.query(topStoreQuery, topStoreParams, (err, topStoreResults) => {
      if (err) {
        console.error("Top store error:", err);
        return res.status(500).json({ error: "Failed to fetch top store" });
      }
      
      db.query(topSellerQuery, topSellerParams, (err, topSellerResults) => {
        if (err) {
          console.error("Top seller error:", err);
          return res.status(500).json({ error: "Failed to fetch top seller" });
        }
        
        res.json({
          success: true,
          stats: {
            totalSales: stats.totalSales || 0,
            totalRevenue: stats.totalRevenue || 0,
            avgSaleValue: stats.avgSaleValue || 0,
            totalItems: stats.totalItems || 0,
            topStore: topStoreResults[0] || { name: "", revenue: 0 },
            topSeller: topSellerResults[0] || { name: "", sales: 0 }
          }
        });
      });
    });
  });
});

// Get all stores for the boss
app.get("/api/boss/stores", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ error: "Authentication required" });
  }

  const userId = req.session.user.id;
  const userRole = req.session.user.role;
  
  if (userRole !== 'boss') {
    return res.status(403).json({ error: "Unauthorized access" });
  }

  const query = `
    SELECT 
      id,
      name,
      code,
      address,
      phone,
      status,
      created_at
    FROM stores 
    WHERE boss_id = ?
    ORDER BY name
  `;
  
  db.query(query, [userId], (err, results) => {
    if (err) {
      console.error("Stores query error:", err);
      return res.status(500).json({ error: "Failed to fetch stores" });
    }
    
    res.json({
      success: true,
      stores: results
    });
  });
});

// Get all sellers for the boss
app.get("/api/boss/sellers", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ error: "Authentication required" });
  }

  const userId = req.session.user.id;
  const userRole = req.session.user.role;
  
  if (userRole !== 'boss') {
    return res.status(403).json({ error: "Unauthorized access" });
  }

  const query = `
    SELECT 
      id,
      username,
      email,
      phone,
      role,
      status,
      created_at
    FROM users 
    WHERE boss_id = ? AND role = 'seller'
    ORDER BY username
  `;
  
  db.query(query, [userId], (err, results) => {
    if (err) {
      console.error("Sellers query error:", err);
      return res.status(500).json({ error: "Failed to fetch sellers" });
    }
    
    res.json({
      success: true,
      sellers: results
    });
  });
});

// ======================
// BOSS DASHBOARD ENDPOINT
// ======================

app.post("/api/boss/dashboard", (req, res) => {
  // Check if user is authenticated
  if (!req.session.user) {
    return res.status(401).json({ 
      success: false,
      error: "Authentication required" 
    });
  }

  const userId = req.session.user.id;
  const userRole = req.session.user.role;

  // Only allow bosses to access this endpoint
  if (userRole !== 'boss') {
    return res.status(403).json({ 
      success: false,
      error: "Unauthorized access. Boss role required." 
    });
  }

  // Get all stores for this boss
  const storesQuery = `
    SELECT 
      s.id, 
      s.name, 
      s.address, 
      s.phone, 
      s.code,
      s.status,
      s.created_at as store_created,
      l.district_name as location,
      l.id as location_id,
      u.username as seller_name,
      u.email as seller_email
    FROM stores s
    LEFT JOIN locations l ON s.location_id = l.id
    LEFT JOIN users u ON s.seller_id = u.id
    WHERE s.boss_id = ?
    ORDER BY s.created_at DESC
  `;

  // Get all sellers for this boss
  const sellersQuery = `
    SELECT 
      u.id, 
      u.username, 
      u.email, 
      u.phone, 
      u.role,
      u.status,
      u.created_at,
      u.profile_image,
      COUNT(s.id) as assigned_stores
    FROM users u
    LEFT JOIN stores s ON u.id = s.seller_id
    WHERE u.boss_id = ? AND u.role = 'seller'
    GROUP BY u.id, u.username, u.email, u.phone, u.role, u.status, u.created_at
    ORDER BY u.created_at DESC
  `;

  // Execute stores and sellers queries in parallel
  Promise.all([
    new Promise((resolve, reject) => {
      db.query(storesQuery, [userId], (err, results) => {
        if (err) reject(err);
        else resolve(results);
      });
    }),
    new Promise((resolve, reject) => {
      db.query(sellersQuery, [userId], (err, results) => {
        if (err) reject(err);
        else resolve(results);
      });
    })
  ])
  .then(([stores, sellers]) => {
    const storeIds = stores.map((store) => store.id);
    const sellerIds = sellers.map((seller) => seller.id);
    
    // Get today's date
    const today = new Date().toISOString().split('T')[0];
    
    // If no stores, return basic data
    if (storeIds.length === 0) {
      return res.json({
        success: true,
        userInfo: {
          id: req.session.user.id,
          username: req.session.user.username,
          email: req.session.user.email,
          role: req.session.user.role,
          profile_image: req.session.user.profile_image
        },
        statistics: {
          totalStores: 0,
          activeStores: 0,
          totalSellers: sellers.length,
          activeSellers: sellers.filter(s => s.status === 'active').length,
          totalSales: 0,
          completedSales: 0,
          pendingSales: 0,
          totalRevenue: 0,
          todaySales: 0,
          todayRevenue: 0
        },
        stores: [],
        sellers: sellers,
        topStores: [],
        topSellers: [],
        recentSales: [],
        monthlyRevenue: [],
        lastUpdated: new Date().toISOString(),
        message: "No stores found. Add stores to start tracking sales."
      });
    }

    // Optimized query for all statistics
    const salesStatsQuery = `
      SELECT 
        COUNT(*) as totalSales,
        SUM(CASE WHEN payment_status = 'paid' THEN 1 ELSE 0 END) as completedSales,
        SUM(CASE WHEN payment_status != 'paid' THEN 1 ELSE 0 END) as pendingSales,
        COALESCE(SUM(CASE WHEN payment_status = 'paid' THEN total_amount ELSE 0 END), 0) as totalRevenue,
        SUM(CASE WHEN DATE(created_at) = ? THEN 1 ELSE 0 END) as todaySales,
        COALESCE(SUM(CASE WHEN DATE(created_at) = ? AND payment_status = 'paid' THEN total_amount ELSE 0 END), 0) as todayRevenue
      FROM sales 
      WHERE store_id IN (?)
    `;

    // Get top performing stores (by revenue)
    const topStoresQuery = `
      SELECT 
        st.id,
        st.name as store_name,
        st.code as store_code,
        COUNT(sa.id) as total_sales,
        COALESCE(SUM(CASE WHEN sa.payment_status = 'paid' THEN sa.total_amount ELSE 0 END), 0) as total_revenue,
        u.username as seller_name
      FROM stores st
      LEFT JOIN sales sa ON st.id = sa.store_id
      LEFT JOIN users u ON st.seller_id = u.id
      WHERE st.boss_id = ?
      GROUP BY st.id, st.name, st.code, u.username
      ORDER BY total_revenue DESC
      LIMIT 5
    `;

    // Get top performing sellers (by sales count)
    const topSellersQuery = `
      SELECT 
        u.id,
        u.username as seller_name,
        u.email as seller_email,
        COUNT(sa.id) as total_sales,
        COALESCE(SUM(CASE WHEN sa.payment_status = 'paid' THEN sa.total_amount ELSE 0 END), 0) as total_revenue,
        COUNT(DISTINCT sa.store_id) as stores_managed
      FROM users u
      LEFT JOIN sales sa ON u.id = sa.seller_id
      WHERE u.boss_id = ? AND u.role = 'seller'
      GROUP BY u.id, u.username, u.email
      ORDER BY total_sales DESC
      LIMIT 5
    `;

    // Recent sales with store and seller info
    const recentSalesQuery = `
      SELECT 
        s.id,
        s.sale_number,
        s.total_amount,
        s.total_items,
        s.payment_status,
        s.payment_method,
        s.customer_name,
        s.customer_phone,
        s.created_at,
        st.name as store_name,
        st.code as store_code,
        u.username as seller_name
      FROM sales s
      JOIN stores st ON s.store_id = st.id
      LEFT JOIN users u ON s.seller_id = u.id
      WHERE s.store_id IN (?)
      ORDER BY s.created_at DESC 
      LIMIT 10
    `;

    // Get monthly revenue data for chart
    const monthlyRevenueQuery = `
      SELECT 
        DATE_FORMAT(created_at, '%Y-%m') as month,
        COALESCE(SUM(CASE WHEN payment_status = 'paid' THEN total_amount ELSE 0 END), 0) as revenue
      FROM sales 
      WHERE store_id IN (?)
        AND created_at >= DATE_SUB(NOW(), INTERVAL 6 MONTH)
      GROUP BY DATE_FORMAT(created_at, '%Y-%m')
      ORDER BY month DESC
      LIMIT 6
    `;

    // Execute all queries in parallel
    Promise.all([
      new Promise((resolve, reject) => {
        db.query(salesStatsQuery, [today, today, storeIds], (err, results) => {
          if (err) reject(err);
          else resolve(results[0]);
        });
      }),
      new Promise((resolve, reject) => {
        db.query(topStoresQuery, [userId], (err, results) => {
          if (err) reject(err);
          else resolve(results);
        });
      }),
      new Promise((resolve, reject) => {
        db.query(topSellersQuery, [userId], (err, results) => {
          if (err) reject(err);
          else resolve(results);
        });
      }),
      new Promise((resolve, reject) => {
        db.query(recentSalesQuery, [storeIds], (err, results) => {
          if (err) reject(err);
          else resolve(results);
        });
      }),
      new Promise((resolve, reject) => {
        db.query(monthlyRevenueQuery, [storeIds], (err, results) => {
          if (err) reject(err);
          else resolve(results);
        });
      })
    ])
    .then(([salesStats, topStores, topSellers, recentSales, monthlyRevenue]) => {
      res.json({
        success: true,
        userInfo: {
          id: req.session.user.id,
          username: req.session.user.username,
          email: req.session.user.email,
          role: req.session.user.role,
          profile_image: req.session.user.profile_image
        },
        statistics: {
          totalStores: stores.length,
          activeStores: stores.filter(store => store.status === 'active').length,
          totalSellers: sellers.length,
          activeSellers: sellers.filter(s => s.status === 'active').length,
          totalSales: salesStats.totalSales || 0,
          completedSales: salesStats.completedSales || 0,
          pendingSales: salesStats.pendingSales || 0,
          totalRevenue: salesStats.totalRevenue || 0,
          todaySales: salesStats.todaySales || 0,
          todayRevenue: salesStats.todayRevenue || 0,
          avgSaleValue: salesStats.totalSales > 0 ? (salesStats.totalRevenue / salesStats.totalSales) : 0
        },
        stores: stores,
        sellers: sellers,
        topStores: topStores || [],
        topSellers: topSellers || [],
        recentSales: recentSales || [],
        monthlyRevenue: monthlyRevenue || [],
        lastUpdated: new Date().toISOString()
      });
    })
    .catch(err => {
      console.error("Dashboard query error:", err);
      res.status(500).json({ 
        success: false,
        error: "Failed to fetch dashboard data" 
      });
    });
  })
  .catch(err => {
    console.error("Stores/Sellers query error:", err);
    res.status(500).json({ 
      success: false,
      error: "Failed to fetch basic dashboard data" 
    });
  });
});

// ======================
// BOSS TODAY'S STATS ENDPOINT
// ======================

app.get("/api/boss/today-stats", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ error: "Authentication required" });
  }

  const userId = req.session.user.id;
  const userRole = req.session.user.role;
  
  if (userRole !== 'boss') {
    return res.status(403).json({ error: "Unauthorized access" });
  }

  const today = new Date().toISOString().split('T')[0];

  // Get stores for this boss
  db.query("SELECT id FROM stores WHERE boss_id = ?", [userId], (err, stores) => {
    if (err) {
      console.error("Today stats error:", err);
      return res.status(500).json({ error: "Database error" });
    }

    if (stores.length === 0) {
      return res.json({
        todaySales: 0,
        todayRevenue: 0,
        pendingCount: 0
      });
    }

    const storeIds = stores.map(store => store.id);

    const todayQuery = `
      SELECT 
        COUNT(*) as todaySales,
        COALESCE(SUM(CASE WHEN payment_status = 'paid' THEN total_amount ELSE 0 END), 0) as todayRevenue,
        SUM(CASE WHEN payment_status != 'paid' THEN 1 ELSE 0 END) as pendingCount
      FROM sales 
      WHERE store_id IN (?) 
        AND DATE(created_at) = ?
    `;

    db.query(todayQuery, [storeIds, today], (err, results) => {
      if (err) {
        console.error("Today stats query error:", err);
        return res.status(500).json({ error: "Failed to fetch today's stats" });
      }

      res.json(results[0]);
    });
  });
});

// ======================
// BOSS PROFILE ENDPOINTS
// ======================

// Get boss profile information
app.get("/api/boss/profile", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ 
      success: false,
      error: "Authentication required" 
    });
  }

  const userId = req.session.user.id;
  const userRole = req.session.user.role;

  if (userRole !== 'boss') {
    return res.status(403).json({ 
      success: false,
      error: "Unauthorized access" 
    });
  }

  const query = `
    SELECT 
      id,
      username,
      email,
      phone,
      profile_image,
      role,
      bio,
      status,
      created_at,
      updated_at
    FROM users 
    WHERE id = ? AND role = 'boss'
  `;

  db.query(query, [userId], (err, results) => {
    if (err) {
      console.error("Profile query error:", err);
      return res.status(500).json({ 
        success: false,
        error: "Failed to fetch profile" 
      });
    }

    if (results.length === 0) {
      return res.status(404).json({ 
        success: false,
        error: "Profile not found" 
      });
    }

    const user = results[0];
    
    // Get additional statistics
    const statsQuery = `
      SELECT 
        (SELECT COUNT(*) FROM stores WHERE boss_id = ?) as total_stores,
        (SELECT COUNT(*) FROM users WHERE boss_id = ? AND role = 'seller') as total_sellers,
        (SELECT COALESCE(SUM(total_amount), 0) FROM sales s 
         JOIN stores st ON s.store_id = st.id 
         WHERE st.boss_id = ? AND s.payment_status = 'paid') as total_revenue,
        (SELECT COUNT(*) FROM sales s 
         JOIN stores st ON s.store_id = st.id 
         WHERE st.boss_id = ?) as total_sales
    `;

    db.query(statsQuery, [userId, userId, userId, userId], (err, statsResults) => {
      if (err) {
        console.error("Stats query error:", err);
        // Return profile without stats if stats query fails
        return res.json({
          success: true,
          profile: user,
          stats: {
            total_stores: 0,
            total_sellers: 0,
            total_revenue: 0,
            total_sales: 0
          }
        });
      }

      const stats = statsResults[0] || {};
      
      res.json({
        success: true,
        profile: user,
        stats: {
          total_stores: stats.total_stores || 0,
          total_sellers: stats.total_sellers || 0,
          total_revenue: stats.total_revenue || 0,
          total_sales: stats.total_sales || 0
        }
      });
    });
  });
});

// Update boss profile
app.put("/api/boss/profile", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ 
      success: false,
      error: "Authentication required" 
    });
  }

  const userId = req.session.user.id;
  const userRole = req.session.user.role;

  if (userRole !== 'boss') {
    return res.status(403).json({ 
      success: false,
      error: "Unauthorized access" 
    });
  }

  const { 
    username, 
    email, 
    phone, 
    role, 
    bio, 
    status 
  } = req.body;

  // Basic validation
  if (!username || !email) {
    return res.status(400).json({ 
      success: false,
      error: "Username and email are required" 
    });
  }

  // Check if email already exists (excluding current user)
  const emailCheckQuery = `
    SELECT id FROM users WHERE email = ? AND id != ? AND role = 'boss'
  `;

  db.query(emailCheckQuery, [email, userId], (err, emailResults) => {
    if (err) {
      console.error("Email check error:", err);
      return res.status(500).json({ 
        success: false,
        error: "Database error" 
      });
    }

    if (emailResults.length > 0) {
      return res.status(400).json({ 
        success: false,
        error: "Email already exists" 
      });
    }

    // Check if username already exists (excluding current user)
    const usernameCheckQuery = `
      SELECT id FROM users WHERE username = ? AND id != ? AND role = 'boss'
    `;

    db.query(usernameCheckQuery, [username, userId], (err, usernameResults) => {
      if (err) {
        console.error("Username check error:", err);
        return res.status(500).json({ 
          success: false,
          error: "Database error" 
        });
      }

      if (usernameResults.length > 0) {
        return res.status(400).json({ 
          success: false,
          error: "Username already exists" 
        });
      }

      // Update profile
      const updateQuery = `
        UPDATE users 
        SET 
          username = ?,
          email = ?,
          phone = ?,
          role = ?,
          bio = ?,
          status = ?,
          updated_at = CURRENT_TIMESTAMP
        WHERE id = ? AND role = 'boss'
      `;

      const updateParams = [
        username, 
        email, 
        phone || null, 
        role || null, 
        bio || null, 
        status || null,
        userId
      ];

      db.query(updateQuery, updateParams, (err, updateResult) => {
        if (err) {
          console.error("Update profile error:", err);
          return res.status(500).json({ 
            success: false,
            error: "Failed to update profile" 
          });
        }

        if (updateResult.affectedRows === 0) {
          return res.status(404).json({ 
            success: false,
            error: "Profile not found" 
          });
        }

        // Update session user information
        req.session.user.username = username;
        req.session.user.email = email;
        req.session.user.phone = phone;

        // Get updated profile
        const getQuery = `
          SELECT 
            id,
            username,
            email,
            phone,
            profile_image,
            role,
            bio,
            status,
            created_at,
            updated_at
          FROM users 
          WHERE id = ?
        `;

        db.query(getQuery, [userId], (err, userResults) => {
          if (err) {
            console.error("Get updated profile error:", err);
            return res.status(500).json({ 
              success: false,
              error: "Profile updated but failed to fetch updated data" 
            });
          }

          res.json({
            success: true,
            message: "Profile updated successfully",
            profile: userResults[0]
          });
        });
      });
    });
  });
});

// Change password
app.put("/api/boss/change-password", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ 
      success: false,
      error: "Authentication required" 
    });
  }

  const userId = req.session.user.id;
  const userRole = req.session.user.role;

  if (userRole !== 'boss') {
    return res.status(403).json({ 
      success: false,
      error: "Unauthorized access" 
    });
  }

  const { current_password, new_password, confirm_password } = req.body;

  // Validation
  if (!current_password || !new_password || !confirm_password) {
    return res.status(400).json({ 
      success: false,
      error: "All password fields are required" 
    });
  }

  if (new_password !== confirm_password) {
    return res.status(400).json({ 
      success: false,
      error: "New passwords do not match" 
    });
  }

  if (new_password.length < 6) {
    return res.status(400).json({ 
      success: false,
      error: "New password must be at least 6 characters long" 
    });
  }

  // Get current password hash
  const getPasswordQuery = `
    SELECT password_hash FROM users WHERE id = ? AND role = 'boss'
  `;

  db.query(getPasswordQuery, [userId], (err, results) => {
    if (err) {
      console.error("Get password error:", err);
      return res.status(500).json({ 
        success: false,
        error: "Database error" 
      });
    }

    if (results.length === 0) {
      return res.status(404).json({ 
        success: false,
        error: "User not found" 
      });
    }

    const currentPasswordHash = results[0].password_hash;

    // Verify current password
    bcrypt.compare(current_password, currentPasswordHash, (err, isMatch) => {
      if (err) {
        console.error("Password compare error:", err);
        return res.status(500).json({ 
          success: false,
          error: "Server error" 
        });
      }

      if (!isMatch) {
        return res.status(400).json({ 
          success: false,
          error: "Current password is incorrect" 
        });
      }

      // Hash new password
      bcrypt.hash(new_password, 10, (err, newPasswordHash) => {
        if (err) {
          console.error("Hash password error:", err);
          return res.status(500).json({ 
            success: false,
            error: "Failed to hash password" 
          });
        }

        // Update password
        const updateQuery = `
          UPDATE users 
          SET 
            password_hash = ?,
            updated_at = CURRENT_TIMESTAMP
          WHERE id = ? AND role = 'boss'
        `;

        db.query(updateQuery, [newPasswordHash, userId], (err, updateResult) => {
          if (err) {
            console.error("Update password error:", err);
            return res.status(500).json({ 
              success: false,
              error: "Failed to update password" 
            });
          }

          if (updateResult.affectedRows === 0) {
            return res.status(404).json({ 
              success: false,
              error: "User not found" 
            });
          }

          // Logout user from other sessions (optional)
          req.session.regenerate((err) => {
            if (err) {
              console.error("Session regenerate error:", err);
              // Password was changed, just continue
            }

            res.json({
              success: true,
              message: "Password changed successfully"
            });
          });
        });
      });
    });
  });
});

// Upload profile image
app.post("/api/boss/upload-profile-image", upload.single('profile_image'), (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ 
      success: false,
      error: "Authentication required" 
    });
  }

  const userId = req.session.user.id;
  const userRole = req.session.user.role;

  if (userRole !== 'boss') {
    return res.status(403).json({ 
      success: false,
      error: "Unauthorized access" 
    });
  }

  if (!req.file) {
    return res.status(400).json({ 
      success: false,
      error: "No file uploaded" 
    });
  }

  // Validate file type
  const allowedTypes = ['image/jpeg', 'image/png', 'image/gif'];
  if (!allowedTypes.includes(req.file.mimetype)) {
    return res.status(400).json({ 
      success: false,
      error: "Invalid file type. Only JPEG, PNG and GIF are allowed." 
    });
  }

  // Validate file size (max 5MB)
  if (req.file.size > 5 * 1024 * 1024) {
    return res.status(400).json({ 
      success: false,
      error: "File size too large. Maximum 5MB allowed." 
    });
  }

  const imagePath = `/uploads/profiles/${req.file.filename}`;

  // Update profile image in database
  const updateQuery = `
    UPDATE users 
    SET 
      profile_image = ?,
      updated_at = CURRENT_TIMESTAMP
    WHERE id = ? AND role = 'boss'
  `;

  db.query(updateQuery, [imagePath, userId], (err, updateResult) => {
    if (err) {
      console.error("Update profile image error:", err);
      return res.status(500).json({ 
        success: false,
        error: "Failed to update profile image" 
      });
    }

    if (updateResult.affectedRows === 0) {
      return res.status(404).json({ 
        success: false,
        error: "User not found" 
      });
    }

    // Update session
    req.session.user.profile_image = imagePath;

    res.json({
      success: true,
      message: "Profile image updated successfully",
      image_url: imagePath
    });
  });
});

// Delete profile image
app.delete("/api/boss/profile-image", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ 
      success: false,
      error: "Authentication required" 
    });
  }

  const userId = req.session.user.id;
  const userRole = req.session.user.role;

  if (userRole !== 'boss') {
    return res.status(403).json({ 
      success: false,
      error: "Unauthorized access" 
    });
  }

  const updateQuery = `
    UPDATE users 
    SET 
      profile_image = NULL,
      updated_at = CURRENT_TIMESTAMP
    WHERE id = ? AND role = 'boss'
  `;

  db.query(updateQuery, [userId], (err, updateResult) => {
    if (err) {
      console.error("Delete profile image error:", err);
      return res.status(500).json({ 
        success: false,
        error: "Failed to delete profile image" 
      });
    }

    if (updateResult.affectedRows === 0) {
      return res.status(404).json({ 
        success: false,
        error: "User not found" 
      });
    }

    // Update session
    req.session.user.profile_image = null;

    res.json({
      success: true,
      message: "Profile image removed successfully"
    });
  });
});

// ======================
// CATEGORIES ENDPOINTS
// ======================

// Get active categories for dropdown selection (boss specific)
app.get("/api/boss/categories/select", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ error: "Unauthorized" });
  }

  const bossId = req.session.user.id;

  const query = `
    SELECT id, name, description
    FROM categories
    WHERE boss_id = ?
      AND status = 'active'
    ORDER BY name ASC
  `;

  db.query(query, [bossId], (err, results) => {
    if (err) {
      console.error("Select categories error:", err);
      return res.status(500).json({ 
        error: "Database error",
        details: err.message 
      });
    }
    res.json(results);
  });
});

// Create new category (boss specific)
app.post("/api/boss/categories", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ 
      error: "Unauthorized" 
    });
  }

  const bossId = req.session.user.id;
  const { name, description, status = 'active' } = req.body;

  // Validation
  if (!name || name.trim() === '') {
    return res.status(400).json({ 
      error: "Category name is required" 
    });
  }

  const cleanedName = name.trim();

  // Check if category name already exists for this boss
  db.query(
    "SELECT id FROM categories WHERE name = ? AND boss_id = ?",
    [cleanedName, bossId],
    (checkErr, checkResults) => {
      if (checkErr) {
        console.error("Check error:", checkErr);
        return res.status(500).json({ error: "Database error" });
      }

      if (checkResults.length > 0) {
        return res.status(400).json({ 
          error: "Category name already exists for your account" 
        });
      }

      // Create category
      const query = `
        INSERT INTO categories 
        (boss_id, name, description, status, created_at, updated_at)
        VALUES (?, ?, ?, ?, NOW(), NOW())
      `;

      db.query(
        query,
        [bossId, cleanedName, description || null, status],
        (err, result) => {
          if (err) {
            console.error("Create error:", err);
            return res.status(500).json({ error: "Failed to create category" });
          }

          // Get the created category with all fields
          db.query(
            "SELECT id, name, description, status FROM categories WHERE id = ?",
            [result.insertId],
            (fetchErr, fetchResults) => {
              if (fetchErr) {
                console.error("Fetch error:", fetchErr);
                return res.status(500).json({ error: "Failed to fetch created category" });
              }

              res.json({ 
                success: true,
                message: "Category created successfully",
                data: fetchResults[0]
              });
            }
          );
        }
      );
    }
  );
});

// Get categories with statistics (for the stats cards)
app.get("/api/boss/categories/stats", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ error: "Unauthorized" });
  }

  const bossId = req.session.user.id;

  const query = `
    SELECT 
      COUNT(*) as total_categories,
      SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) as active_categories,
      SUM(CASE WHEN status = 'inactive' THEN 1 ELSE 0 END) as inactive_categories,
      (
        SELECT COUNT(DISTINCT p.category_id)
        FROM products p
        INNER JOIN categories c ON p.category_id = c.id
        WHERE c.boss_id = ? AND p.status = 'active'
      ) as categories_with_products,
      (
        SELECT COUNT(*)
        FROM products p
        INNER JOIN categories c ON p.category_id = c.id
        WHERE c.boss_id = ? AND p.status = 'active'
      ) as total_products
    FROM categories 
    WHERE boss_id = ?
  `;

  db.query(query, [bossId, bossId, bossId], (err, results) => {
    if (err) {
      console.error("Stats error:", err);
      return res.status(500).json({ 
        error: "Database error",
        details: err.message 
      });
    }

    res.json({
      success: true,
      data: results[0]
    });
  });
});

// Get all categories with product count (for table view)
app.get("/api/boss/categories/all", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ error: "Unauthorized" });
  }

  const bossId = req.session.user.id;
  const { search = '' } = req.query;

  let whereClause = "WHERE c.boss_id = ?";
  const params = [bossId];

  if (search) {
    whereClause += " AND (c.name LIKE ? OR c.description LIKE ?)";
    const searchTerm = `%${search}%`;
    params.push(searchTerm, searchTerm);
  }

  const query = `
    SELECT 
      c.id,
      c.name,
      c.description,
      c.status,
      c.created_at,
      (
        SELECT COUNT(*) 
        FROM products p 
        WHERE p.category_id = c.id AND p.status = 'active'
      ) as product_count
    FROM categories c
    ${whereClause}
    ORDER BY c.name ASC
  `;

  db.query(query, params, (err, results) => {
    if (err) {
      console.error("All categories error:", err);
      return res.status(500).json({ 
        error: "Database error",
        details: err.message 
      });
    }

    res.json({
      success: true,
      data: results
    });
  });
});

// Get single category by ID
app.get("/api/boss/categories/:id", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ error: "Unauthorized" });
  }

  const bossId = req.session.user.id;
  const { id } = req.params;

  const query = `
    SELECT 
      c.id,
      c.name,
      c.description,
      c.status,
      c.created_at,
      (
        SELECT COUNT(*) 
        FROM products p 
        WHERE p.category_id = c.id AND p.status = 'active'
      ) as product_count
    FROM categories c
    WHERE c.id = ? AND c.boss_id = ?
  `;

  db.query(query, [id, bossId], (err, results) => {
    if (err) {
      console.error("Single category error:", err);
      return res.status(500).json({ 
        error: "Database error",
        details: err.message 
      });
    }
    
    if (results.length === 0) {
      return res.status(404).json({ 
        error: "Category not found" 
      });
    }
    
    res.json({
      success: true,
      data: results[0]
    });
  });
});

// Update category
app.put("/api/boss/categories/:id", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ error: "Unauthorized" });
  }

  const bossId = req.session.user.id;
  const { id } = req.params;
  const { name, description, status } = req.body;

  // Validation
  if (!name || name.trim() === '') {
    return res.status(400).json({ 
      error: "Category name is required" 
    });
  }

  const cleanedName = name.trim();

  // Check if category exists and belongs to this boss
  db.query(
    "SELECT id FROM categories WHERE id = ? AND boss_id = ?",
    [id, bossId],
    (checkErr, checkResults) => {
      if (checkErr) {
        console.error("Check error:", checkErr);
        return res.status(500).json({ error: "Database error" });
      }

      if (checkResults.length === 0) {
        return res.status(404).json({ 
          error: "Category not found or unauthorized" 
        });
      }

      // Check if category name already exists for this boss (excluding current category)
      db.query(
        "SELECT id FROM categories WHERE name = ? AND boss_id = ? AND id != ?",
        [cleanedName, bossId, id],
        (nameErr, nameResults) => {
          if (nameErr) {
            console.error("Name check error:", nameErr);
            return res.status(500).json({ error: "Database error" });
          }

          if (nameResults.length > 0) {
            return res.status(400).json({ 
              error: "Category name already exists for your account" 
            });
          }

          // Update category
          const query = `
            UPDATE categories SET
              name = ?,
              description = ?,
              status = ?,
              updated_at = NOW()
            WHERE id = ? AND boss_id = ?
          `;

          db.query(
            query,
            [cleanedName, description || null, status || 'active', id, bossId],
            (err, result) => {
              if (err) {
                console.error("Update error:", err);
                return res.status(500).json({ error: "Failed to update category" });
              }

              res.json({ 
                success: true,
                message: "Category updated successfully" 
              });
            }
          );
        }
      );
    }
  );
});

// Update category status
app.patch("/api/boss/categories/:id/status", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ error: "Unauthorized" });
  }

  const bossId = req.session.user.id;
  const { id } = req.params;
  const { status } = req.body;

  if (!['active', 'inactive'].includes(status)) {
    return res.status(400).json({ 
      error: "Invalid status value. Must be 'active' or 'inactive'" 
    });
  }

  // Check if category has active products when trying to deactivate
  if (status === 'inactive') {
    db.query(
      "SELECT COUNT(*) as active_products FROM products WHERE category_id = ? AND status = 'active'",
      [id],
      (checkErr, checkResults) => {
        if (checkErr) {
          console.error("Check error:", checkErr);
          return res.status(500).json({ error: "Database error" });
        }

        if (checkResults[0].active_products > 0) {
          return res.status(400).json({ 
            error: "Cannot deactivate category with active products" 
          });
        }

        updateCategoryStatus();
      }
    );
  } else {
    updateCategoryStatus();
  }

  function updateCategoryStatus() {
    const query = `
      UPDATE categories 
      SET status = ?, updated_at = NOW() 
      WHERE id = ? AND boss_id = ?
    `;

    db.query(query, [status, id, bossId], (err, result) => {
      if (err) {
        console.error("Status update error:", err);
        return res.status(500).json({ error: "Failed to update status" });
      }

      if (result.affectedRows === 0) {
        return res.status(404).json({ error: "Category not found or unauthorized" });
      }

      res.json({ 
        success: true,
        message: `Category status updated to ${status}` 
      });
    });
  }
});

// Delete category
app.delete("/api/boss/categories/:id", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ error: "Unauthorized" });
  }

  const bossId = req.session.user.id;
  const { id } = req.params;

  // Check if category has products
  db.query(
    "SELECT COUNT(*) as product_count FROM products WHERE category_id = ?",
    [id],
    (checkErr, checkResults) => {
      if (checkErr) {
        console.error("Check error:", checkErr);
        return res.status(500).json({ error: "Database error" });
      }

      if (checkResults[0].product_count > 0) {
        return res.status(400).json({ 
          error: "Cannot delete category with products" 
        });
      }

      // Delete category
      const query = `
        DELETE FROM categories 
        WHERE id = ? AND boss_id = ?
      `;

      db.query(query, [id, bossId], (err, result) => {
        if (err) {
          console.error("Delete error:", err);
          return res.status(500).json({ error: "Failed to delete category" });
        }

        if (result.affectedRows === 0) {
          return res.status(404).json({ error: "Category not found or unauthorized" });
        }

        res.json({ 
          success: true,
          message: "Category deleted successfully" 
        });
      });
    }
  );
});

// Search categories for autocomplete
app.get("/api/boss/categories/search", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ error: "Unauthorized" });
  }

  const bossId = req.session.user.id;
  const { q = '', limit = 10 } = req.query;

  if (!q || q.trim() === '') {
    return res.json([]);
  }

  const searchTerm = `%${q.trim()}%`;
  
  const query = `
    SELECT 
      id,
      name,
      description
    FROM categories
    WHERE boss_id = ? 
      AND status = 'active'
      AND (name LIKE ? OR description LIKE ?)
    ORDER BY name ASC
    LIMIT ?
  `;

  db.query(query, [bossId, searchTerm, searchTerm, parseInt(limit)], (err, results) => {
    if (err) {
      console.error("Search error:", err);
      return res.status(500).json({ error: "Database error" });
    }

    res.json(results);
  });
});

// Get categories with product counts (for dropdown)
app.get("/api/boss/categories/with-products", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ error: "Unauthorized" });
  }

  const bossId = req.session.user.id;

  const query = `
    SELECT 
      c.id,
      c.name,
      c.description,
      (
        SELECT COUNT(*) 
        FROM products p 
        WHERE p.category_id = c.id AND p.status = 'active'
      ) as product_count
    FROM categories c
    WHERE c.boss_id = ?
      AND c.status = 'active'
    ORDER BY c.name ASC
  `;

  db.query(query, [bossId], (err, results) => {
    if (err) {
      console.error("Categories with products error:", err);
      return res.status(500).json({ error: "Database error" });
    }

    res.json(results);
  });
});

// Get recent categories (for dashboard widget)
app.get("/api/boss/categories/recent", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ error: "Unauthorized" });
  }

  const bossId = req.session.user.id;
  const { limit = 5 } = req.query;

  const query = `
    SELECT 
      id,
      name,
      description,
      created_at,
      (
        SELECT COUNT(*) 
        FROM products p 
        WHERE p.category_id = categories.id AND p.status = 'active'
      ) as product_count
    FROM categories
    WHERE boss_id = ?
      AND status = 'active'
    ORDER BY created_at DESC
    LIMIT ?
  `;

  db.query(query, [bossId, parseInt(limit)], (err, results) => {
    if (err) {
      console.error("Recent categories error:", err);
      return res.status(500).json({ error: "Database error" });
    }

    res.json({
      success: true,
      data: results
    });
  });
});

// Get category usage report
app.get("/api/boss/categories/report", (req, res) => {
  if (!req.session.user || req.session.user.role !== "boss") {
    return res.status(403).json({ error: "Unauthorized" });
  }

  const bossId = req.session.user.id;

  const query = `
    SELECT 
      c.id,
      c.name,
      c.status,
      COUNT(p.id) as total_products,
      SUM(CASE WHEN p.status = 'active' THEN 1 ELSE 0 END) as active_products,
      SUM(CASE WHEN p.status = 'inactive' THEN 1 ELSE 0 END) as inactive_products,
      c.created_at,
      c.updated_at
    FROM categories c
    LEFT JOIN products p ON c.id = p.category_id
    WHERE c.boss_id = ?
    GROUP BY c.id, c.name, c.status, c.created_at, c.updated_at
    ORDER BY total_products DESC, c.name ASC
  `;

  db.query(query, [bossId], (err, results) => {
    if (err) {
      console.error("Report error:", err);
      return res.status(500).json({ error: "Database error" });
    }

    res.json({
      success: true,
      data: results
    });
  });
});

// ===============================
// SELLER SALES MANAGEMENT (VIEW & CREATE)
// ===============================

// POST create new sale - SIMPLIFIED WORKING VERSION
app.post("/api/seller/sales", (req, res) => {
  // console.log("Creating sale with data:", req.body);
  
  if (!req.session.user || req.session.user.role !== "seller") {
    return res.status(403).json({
      success: false,
      error: "Access denied. Seller only."
    });
  }

  const sellerId = req.session.user.id;
  const {
    store_id,
    customer_name = '',
    customer_phone = '',
    payment_method = 'cash',
    items
  } = req.body;
  
  // Validate inputs
  if (!store_id) {
    return res.status(400).json({
      success: false,
      error: "Store ID is required"
    });
  }
  
  if (!items || !Array.isArray(items) || items.length === 0) {
    return res.status(400).json({
      success: false,
      error: "At least one item is required"
    });
  }
  
  // Start transaction
  req.app.locals.db.query('START TRANSACTION', (startErr) => {
    if (startErr) {
      console.error("Start transaction error:", startErr);
      return res.status(500).json({
        success: false,
        error: "Transaction error"
      });
    }
    
    // Step 1: Verify store access
    req.app.locals.db.query(
      `SELECT id FROM stores WHERE id = ? AND seller_id = ?`,
      [store_id, sellerId],
      (storeErr, storeCheck) => {
        if (storeErr) {
          return req.app.locals.db.query('ROLLBACK', () => {
            console.error("Store check error:", storeErr);
            res.status(500).json({
              success: false,
              error: "Database error"
            });
          });
        }
        
        if (storeCheck.length === 0) {
          return req.app.locals.db.query('ROLLBACK', () => {
            res.status(403).json({
              success: false,
              error: "You are not authorized to sell from this store"
            });
          });
        }
        
        // Step 2: Generate sale number
        const date = new Date();
        const year = date.getFullYear();
        const month = String(date.getMonth() + 1).padStart(2, '0');
        const day = String(date.getDate()).padStart(2, '0');
        const timestamp = Date.now().toString().slice(-6);
        const saleNumber = `SALE-${year}${month}${day}-${timestamp}`;
        
        // Step 3: Process items and calculate totals
        let subtotal = 0;
        let totalItems = 0;
        let processedItems = 0;
        let hasError = false;
        let errorMessage = '';
        
        // First, validate all items
        items.forEach((item, index) => {
          if (!item.product_id || !item.quantity || item.quantity < 1) {
            hasError = true;
            errorMessage = "Invalid item data for product " + (index + 1);
            return;
          }
          
          req.app.locals.db.query(
            `SELECT name, selling_price, current_stock 
             FROM products 
             WHERE id = ? AND store_id = ? AND status = 'active'`,
            [item.product_id, store_id],
            (productErr, productCheck) => {
              if (productErr) {
                hasError = true;
                errorMessage = "Database error checking product";
                return;
              }
              
              if (productCheck.length === 0) {
                hasError = true;
                errorMessage = `Product ${item.product_id} not found or inactive`;
                return;
              }
              
              const product = productCheck[0];
              
              if (product.current_stock < item.quantity) {
                hasError = true;
                errorMessage = `Insufficient stock for ${product.name}. Available: ${product.current_stock}`;
                return;
              }
              
              const unitPrice = item.unit_price || product.selling_price;
              subtotal += unitPrice * item.quantity;
              totalItems += item.quantity;
              
              processedItems++;
              
              // When all items are validated
              if (processedItems === items.length) {
                if (hasError) {
                  return req.app.locals.db.query('ROLLBACK', () => {
                    res.status(400).json({
                      success: false,
                      error: errorMessage
                    });
                  });
                }
                
                // Create sale record
                const totalAmount = subtotal;
                const saleSql = `
                  INSERT INTO sales (
                    sale_number, store_id, seller_id, total_items, subtotal,
                    total_amount, payment_method, payment_status, 
                    customer_name, customer_phone, created_at
                  ) VALUES (?, ?, ?, ?, ?, ?, ?, 'paid', ?, ?, NOW())
                `;
                
                req.app.locals.db.query(saleSql, [
                  saleNumber, store_id, sellerId, totalItems, subtotal,
                  totalAmount, payment_method, customer_name, customer_phone
                ], (saleErr, saleResult) => {
                  if (saleErr) {
                    return req.app.locals.db.query('ROLLBACK', () => {
                      console.error("Create sale error:", saleErr);
                      res.status(500).json({
                        success: false,
                        error: "Failed to create sale record"
                      });
                    });
                  }
                  
                  const saleId = saleResult.insertId;
                  let itemsCreated = 0;
                  let itemsError = false;
                  
                  // Create sale items and update stock
                  items.forEach((item) => {
                    // Get product price
                    req.app.locals.db.query(
                      'SELECT selling_price FROM products WHERE id = ?',
                      [item.product_id],
                      (priceErr, productResult) => {
                        if (priceErr) {
                          itemsError = true;
                          return;
                        }
                        
                        const unitPrice = item.unit_price || productResult[0].selling_price;
                        const itemTotal = unitPrice * item.quantity;
                        
                        // Insert sale item
                        req.app.locals.db.query(
                          `INSERT INTO sale_items (
                            sale_id, product_id, quantity, unit_price, total_price
                          ) VALUES (?, ?, ?, ?, ?)`,
                          [saleId, item.product_id, item.quantity, unitPrice, itemTotal],
                          (itemErr) => {
                            if (itemErr) {
                              itemsError = true;
                              return;
                            }
                            
                            // Update product stock
                            req.app.locals.db.query(
                              `UPDATE products SET current_stock = current_stock - ? WHERE id = ?`,
                              [item.quantity, item.product_id],
                              (stockErr) => {
                                if (stockErr) {
                                  itemsError = true;
                                  return;
                                }
                                
                                itemsCreated++;
                                
                                // When all items are processed
                                if (itemsCreated === items.length) {
                                  if (itemsError) {
                                    return req.app.locals.db.query('ROLLBACK', () => {
                                      res.status(500).json({
                                        success: false,
                                        error: "Failed to process sale items"
                                      });
                                    });
                                  }
                                  
                                  // Commit transaction
                                  req.app.locals.db.query('COMMIT', (commitErr) => {
                                    if (commitErr) {
                                      return req.app.locals.db.query('ROLLBACK', () => {
                                        console.error("Commit error:", commitErr);
                                        res.status(500).json({
                                          success: false,
                                          error: "Failed to complete sale"
                                        });
                                      });
                                    }
                                    
                                    console.log("Sale created successfully:", saleNumber);
                                    res.json({
                                      success: true,
                                      message: "Sale created successfully",
                                      sale_id: saleId,
                                      sale_number: saleNumber,
                                      total_amount: totalAmount
                                    });
                                  });
                                }
                              }
                            );
                          }
                        );
                      }
                    );
                  });
                });
              }
            }
          );
        });
      }
    );
  });
});

// GET seller sales with filters
app.get("/api/seller/sales", (req, res) => {
  if (!req.session.user || req.session.user.role !== "seller") {
    return res.status(403).json({
      success: false,
      error: "Access denied. Seller only."
    });
  }

  const sellerId = req.session.user.id;
  const { storeId, startDate, endDate, payment_status } = req.query;
  
  let sql = `
    SELECT
      s.id,
      s.sale_number,
      s.total_items,
      s.subtotal,
      s.discount_amount,
      s.tax_amount,
      s.total_amount,
      s.payment_method,
      s.payment_status,
      s.customer_name,
      s.customer_phone,
      s.created_at,
      st.name as store_name
    FROM sales s
    LEFT JOIN stores st ON s.store_id = st.id
    WHERE s.seller_id = ?
  `;
  
  const params = [sellerId];
  
  if (storeId && storeId !== 'all') {
    sql += ` AND s.store_id = ?`;
    params.push(storeId);
  }
  
  if (startDate) {
    sql += ` AND DATE(s.created_at) >= ?`;
    params.push(startDate);
  }
  
  if (endDate) {
    sql += ` AND DATE(s.created_at) <= ?`;
    params.push(endDate);
  }
  
  if (payment_status && payment_status !== 'all') {
    sql += ` AND s.payment_status = ?`;
    params.push(payment_status);
  }
  
  sql += ` ORDER BY s.created_at DESC`;
  
  req.app.locals.db.query(sql, params, (err, results) => {
    if (err) {
      console.error("Fetch sales error:", err);
      return res.status(500).json({
        success: false,
        error: "Database error"
      });
    }
    
    res.json({
      success: true,
      sales: results
    });
  });
});

// GET single sale with items
app.get("/api/seller/sales/:id", (req, res) => {
  if (!req.session.user || req.session.user.role !== "seller") {
    return res.status(403).json({
      success: false,
      error: "Access denied. Seller only."
    });
  }

  const sellerId = req.session.user.id;
  const saleId = req.params.id;
  
  // Get sale details
  const saleSql = `
    SELECT
      s.*,
      st.name as store_name,
      st.address as store_address,
      st.phone as store_phone,
      u.username as seller_name
    FROM sales s
    LEFT JOIN stores st ON s.store_id = st.id
    LEFT JOIN users u ON s.seller_id = u.id
    WHERE s.id = ? AND s.seller_id = ?
  `;
  
  req.app.locals.db.query(saleSql, [saleId, sellerId], (err, saleResults) => {
    if (err) {
      console.error("Fetch sale details error:", err);
      return res.status(500).json({
        success: false,
        error: "Database error"
      });
    }
    
    if (saleResults.length === 0) {
      return res.status(404).json({
        success: false,
        error: "Sale not found"
      });
    }
    
    // Get sale items
    const itemsSql = `
      SELECT
        si.*,
        p.name as product_name,
        p.product_code,
        p.unit,
        p.selling_price as current_price
      FROM sale_items si
      LEFT JOIN products p ON si.product_id = p.id
      WHERE si.sale_id = ?
      ORDER BY si.id
    `;
    
    req.app.locals.db.query(itemsSql, [saleId], (err, itemResults) => {
      if (err) {
        console.error("Fetch sale items error:", err);
        return res.status(500).json({
          success: false,
          error: "Database error"
        });
      }
      
      res.json({
        success: true,
        sale: saleResults[0],
        items: itemResults
      });
    });
  });
});

// GET products for sale creation
app.get("/api/seller/products-for-sale", (req, res) => {
  if (!req.session.user || req.session.user.role !== "seller") {
    return res.status(403).json({
      success: false,
      error: "Access denied. Seller only."
    });
  }

  const sellerId = req.session.user.id;
  const { storeId, search = '' } = req.query;
  
  // console.log("Fetching products for store:", storeId, "search:", search);
  
  if (!storeId) {
    return res.status(400).json({
      success: false,
      error: "Store ID is required"
    });
  }
  
  // Verify store access
  req.app.locals.db.query(
    `SELECT id FROM stores WHERE id = ? AND seller_id = ?`,
    [storeId, sellerId],
    (err, storeCheck) => {
      if (err) {
        console.error("Store check error:", err);
        return res.status(500).json({
          success: false,
          error: "Database error"
        });
      }
      
      if (storeCheck.length === 0) {
        return res.status(403).json({
          success: false,
          error: "No access to this store"
        });
      }
      
      let sql = `
        SELECT
          id,
          product_code,
          name,
          unit,
          selling_price,
          current_stock
        FROM products
        WHERE store_id = ? 
        AND status = 'active'
        AND current_stock > 0
      `;
      
      const params = [storeId];
      
      if (search && search.trim() !== '') {
        sql += ` AND (name LIKE ? OR product_code LIKE ?)`;
        params.push(`%${search.trim()}%`, `%${search.trim()}%`);
      }
      
      sql += ` ORDER BY name LIMIT 50`;
      
      req.app.locals.db.query(sql, params, (err, results) => {
        if (err) {
          console.error("Fetch products error:", err);
          return res.status(500).json({
            success: false,
            error: "Database error"
          });
        }
        
        // console.log("Found products:", results.length);
        res.json({
          success: true,
          products: results
        });
      });
    }
  );
});

// GET seller's stores
app.get("/api/seller/my-stores", (req, res) => {
  if (!req.session.user || req.session.user.role !== "seller") {
    return res.status(403).json({
      success: false,
      error: "Access denied. Seller only."
    });
  }

  const sellerId = req.session.user.id;
  
  const sql = `
    SELECT
      id,
      name,
      code,
      address,
      phone
    FROM stores
    WHERE seller_id = ? 
    AND status = 'active'
    ORDER BY name
  `;
  
  req.app.locals.db.query(sql, [sellerId], (err, results) => {
    if (err) {
      console.error("Fetch stores error:", err);
      return res.status(500).json({
        success: false,
        error: "Database error"
      });
    }
    
    res.json({
      success: true,
      stores: results
    });
  });
});

// GET sales statistics for seller dashboard
app.get("/api/seller/sales-stats", (req, res) => {
  if (!req.session.user || req.session.user.role !== "seller") {
    return res.status(403).json({
      success: false,
      error: "Access denied. Seller only."
    });
  }

  const sellerId = req.session.user.id;
  
  const sql = `
    SELECT
      COUNT(*) as total_sales,
      COALESCE(SUM(total_amount), 0) as total_revenue,
      COALESCE(SUM(total_items), 0) as total_items_sold,
      COALESCE(AVG(total_amount), 0) as avg_sale_value
    FROM sales
    WHERE seller_id = ? 
    AND DATE(created_at) = CURDATE()
    AND payment_status = 'paid'
  `;
  
  req.app.locals.db.query(sql, [sellerId], (err, results) => {
    if (err) {
      console.error("Fetch sales stats error:", err);
      return res.status(500).json({
        success: false,
        error: "Database error"
      });
    }
    
    res.json({
      success: true,
      stats: results[0] || {}
    });
  });
});

// Get Seller Dashboard Data - Optimized version
// ======================
// UPDATED SELLER DASHBOARD ENDPOINT
// ======================

app.post("/api/seller/dashboard", (req, res) => {
  // Check if user is authenticated
  if (!req.session.user) {
    return res.status(401).json({ 
      success: false,
      error: "Authentication required" 
    });
  }

  const userId = req.session.user.id;
  const userRole = req.session.user.role;

  // Only allow sellers and bosses to access this endpoint
  if (userRole !== 'seller' && userRole !== 'boss') {
    return res.status(403).json({ 
      success: false,
      error: "Unauthorized access. Seller role required." 
    });
  }

  // Get all active stores for this seller
  const storesQuery = `
    SELECT 
      s.id, 
      s.name, 
      s.address, 
      s.phone, 
      s.code,
      s.status,
      s.created_at as store_created,
      l.district_name as location,
      l.id as location_id
    FROM stores s
    LEFT JOIN locations l ON s.location_id = l.id
    WHERE s.seller_id = ? AND s.status = 'active'
    ORDER BY s.created_at DESC
  `;

  db.query(storesQuery, [userId], (err, stores) => {
    if (err) {
      console.error("Stores query error:", err);
      return res.status(500).json({ 
        success: false,
        error: "Failed to fetch stores data" 
      });
    }
    // If no stores, return empty data
    if (stores.length === 0) {
      return res.json({
        success: true,
        totalSales: 0,
        completedSales: 0,
        pendingSales: 0,
        totalRevenue: 0,
        todaySales: 0,
        todayRevenue: 0,
        recentSales: [],
        stores: [],
        storeCount: 0,
        message: "No active stores found"
      });
    }

    const storeIds = stores.map((store) => store.id);

    // Get today's date for filtering today's sales
    const today = new Date().toISOString().split('T')[0];

    // Optimized query for all statistics
    const salesStatsQuery = `
      SELECT 
        COUNT(*) as totalSales,
        SUM(CASE WHEN payment_status = 'paid' THEN 1 ELSE 0 END) as completedSales,
        SUM(CASE WHEN payment_status != 'paid' THEN 1 ELSE 0 END) as pendingSales,
        COALESCE(SUM(CASE WHEN payment_status = 'paid' THEN total_amount ELSE 0 END), 0) as totalRevenue,
        SUM(CASE WHEN DATE(created_at) = ? THEN 1 ELSE 0 END) as todaySales,
        COALESCE(SUM(CASE WHEN DATE(created_at) = ? AND payment_status = 'paid' THEN total_amount ELSE 0 END), 0) as todayRevenue
      FROM sales 
      WHERE store_id IN (?)
    `;

    // Recent sales with all details
    const recentSalesQuery = `
      SELECT 
        s.id,
        s.sale_number,
        s.total_amount,
        s.total_items,
        s.payment_status,
        s.payment_method,
        s.customer_name,
        s.customer_phone,
        s.created_at,
        s.discount_amount,
        s.tax_amount,
        st.name as store_name,
        st.code as store_code,
        st.phone as store_phone
      FROM sales s
      JOIN stores st ON s.store_id = st.id
      WHERE s.store_id IN (?)
      ORDER BY s.created_at DESC 
      LIMIT 10
    `;

    // Execute queries in parallel
    Promise.all([
      new Promise((resolve, reject) => {
        db.query(salesStatsQuery, [today, today, storeIds], (err, results) => {
          if (err) reject(err);
          else resolve(results[0]);
        });
      }),
      new Promise((resolve, reject) => {
        db.query(recentSalesQuery, [storeIds], (err, results) => {
          if (err) reject(err);
          else resolve(results);
        });
      })
    ])
    .then(([salesStats, recentSales]) => {
      // Get monthly revenue data for chart
      const monthlyRevenueQuery = `
        SELECT 
          DATE_FORMAT(created_at, '%Y-%m') as month,
          COALESCE(SUM(CASE WHEN payment_status = 'paid' THEN total_amount ELSE 0 END), 0) as revenue
        FROM sales 
        WHERE store_id IN (?)
          AND created_at >= DATE_SUB(NOW(), INTERVAL 6 MONTH)
        GROUP BY DATE_FORMAT(created_at, '%Y-%m')
        ORDER BY month DESC
        LIMIT 6
      `;

      db.query(monthlyRevenueQuery, [storeIds], (err, monthlyData) => {
        if (err) {
          console.error("Monthly revenue query error:", err);
          // Continue without monthly data
          monthlyData = [];
        }

        res.json({
          success: true,
          userInfo: {
            id: req.session.user.id,
            username: req.session.user.username,
            email: req.session.user.email,
            role: req.session.user.role,
            profile_image: req.session.user.profile_image
          },
          statistics: {
            totalSales: salesStats.totalSales || 0,
            completedSales: salesStats.completedSales || 0,
            pendingSales: salesStats.pendingSales || 0,
            totalRevenue: salesStats.totalRevenue || 0,
            todaySales: salesStats.todaySales || 0,
            todayRevenue: salesStats.todayRevenue || 0,
            storeCount: stores.length,
            activeStoreCount: stores.filter(store => store.status === 'active').length
          },
          recentSales: recentSales || [],
          stores: stores,
          monthlyRevenue: monthlyData || [],
          lastUpdated: new Date().toISOString()
        });
      });
    })
    .catch(err => {
      console.error("Dashboard query error:", err);
      res.status(500).json({ 
        success: false,
        error: "Failed to fetch dashboard data" 
      });
    });
  });
});

// ======================
// GET TODAY'S SALES (Additional endpoint for header)
// ======================

app.get("/api/seller/today-stats", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ error: "Authentication required" });
  }

  const userId = req.session.user.id;
  const today = new Date().toISOString().split('T')[0];

  // Get stores for this seller
  db.query("SELECT id FROM stores WHERE seller_id = ? AND status = 'active'", [userId], (err, stores) => {
    if (err) {
      console.error("Today stats error:", err);
      return res.status(500).json({ error: "Database error" });
    }

    if (stores.length === 0) {
      return res.json({
        todaySales: 0,
        todayRevenue: 0,
        pendingCount: 0
      });
    }

    const storeIds = stores.map(store => store.id);

    const todayQuery = `
      SELECT 
        COUNT(*) as todaySales,
        COALESCE(SUM(CASE WHEN payment_status = 'paid' THEN total_amount ELSE 0 END), 0) as todayRevenue,
        SUM(CASE WHEN payment_status != 'paid' THEN 1 ELSE 0 END) as pendingCount
      FROM sales 
      WHERE store_id IN (?) 
        AND DATE(created_at) = ?
    `;

    db.query(todayQuery, [storeIds, today], (err, results) => {
      if (err) {
        console.error("Today stats query error:", err);
        return res.status(500).json({ error: "Failed to fetch today's stats" });
      }

      res.json(results[0]);
    });
  });
});

// ======================
// CUSTOMERS ENDPOINTS
// ======================

// Get all customers for a seller
app.get("/api/seller/customers", (req, res) => {
  // Check authentication
  if (!req.session.user) {
    return res.status(401).json({ 
      success: false,
      error: "Authentication required" 
    });
  }

  const userId = req.session.user.id;
  const userRole = req.session.user.role;

  // Only allow sellers and bosses
  if (userRole !== 'seller' && userRole !== 'boss') {
    return res.status(403).json({ 
      success: false,
      error: "Unauthorized access" 
    });
  }

  // Get stores for this seller
  db.query("SELECT id FROM stores WHERE seller_id = ? AND status = 'active'", [userId], (err, stores) => {
    if (err) {
      console.error("Customers stores error:", err);
      return res.status(500).json({ 
        success: false,
        error: "Database error" 
      });
    }

    if (stores.length === 0) {
      return res.json({
        success: true,
        customers: [],
        totalCustomers: 0,
        totalSpent: 0
      });
    }

    const storeIds = stores.map(store => store.id);

    // Get unique customers from sales
    const customersQuery = `
      SELECT 
        customer_name,
        customer_phone,
        COUNT(*) as total_purchases,
        SUM(total_amount) as total_spent,
        MAX(created_at) as last_purchase,
        GROUP_CONCAT(DISTINCT store_id) as store_ids,
        GROUP_CONCAT(DISTINCT payment_method) as payment_methods
      FROM sales
      WHERE store_id IN (?)
        AND customer_name IS NOT NULL
        AND customer_name != ''
      GROUP BY customer_name, customer_phone
      ORDER BY last_purchase DESC
    `;

    db.query(customersQuery, [storeIds], (err, customers) => {
      if (err) {
        console.error("Customers query error:", err);
        return res.status(500).json({ 
          success: false,
          error: "Failed to fetch customers" 
        });
      }

      // Calculate totals
      const totalCustomers = customers.length;
      const totalSpent = customers.reduce((sum, customer) => sum + parseFloat(customer.total_spent || 0), 0);

      res.json({
        success: true,
        customers: customers,
        totalCustomers,
        totalSpent,
        storeCount: stores.length
      });
    });
  });
});

// Get customer details and purchase history
app.get("/api/seller/customers/:phone", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ error: "Authentication required" });
  }

  const userId = req.session.user.id;
  const { phone } = req.params;

  // Get stores for this seller
  db.query("SELECT id FROM stores WHERE seller_id = ? AND status = 'active'", [userId], (err, stores) => {
    if (err) {
      console.error("Customer detail stores error:", err);
      return res.status(500).json({ error: "Database error" });
    }

    if (stores.length === 0) {
      return res.json({
        success: true,
        customer: null,
        purchases: []
      });
    }

    const storeIds = stores.map(store => store.id);

    // Get customer purchases
    const purchasesQuery = `
      SELECT 
        s.*,
        st.name as store_name,
        st.code as store_code,
        st.phone as store_phone
      FROM sales s
      JOIN stores st ON s.store_id = st.id
      WHERE s.store_id IN (?)
        AND s.customer_phone = ?
      ORDER BY s.created_at DESC
    `;

    db.query(purchasesQuery, [storeIds, phone], (err, purchases) => {
      if (err) {
        console.error("Customer purchases error:", err);
        return res.status(500).json({ error: "Failed to fetch customer purchases" });
      }

      if (purchases.length === 0) {
        return res.json({
          success: true,
          customer: null,
          purchases: []
        });
      }

      // Get customer info from first purchase
      const firstPurchase = purchases[0];
      const customer = {
        name: firstPurchase.customer_name,
        phone: firstPurchase.customer_phone,
        total_purchases: purchases.length,
        total_spent: purchases.reduce((sum, p) => sum + parseFloat(p.total_amount || 0), 0),
        first_purchase: purchases[purchases.length - 1].created_at,
        last_purchase: purchases[0].created_at,
        favorite_store: getMostFrequentStore(purchases),
        payment_methods: [...new Set(purchases.map(p => p.payment_method))]
      };

      res.json({
        success: true,
        customer,
        purchases
      });
    });
  });
});

// Helper function to find most frequent store
function getMostFrequentStore(purchases) {
  const storeCount = {};
  purchases.forEach(p => {
    storeCount[p.store_name] = (storeCount[p.store_name] || 0) + 1;
  });
  
  return Object.keys(storeCount).reduce((a, b) => 
    storeCount[a] > storeCount[b] ? a : b
  );
}

// Search customers
app.get("/api/seller/customers/search/:query", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ error: "Authentication required" });
  }

  const userId = req.session.user.id;
  const { query } = req.params;

  db.query("SELECT id FROM stores WHERE seller_id = ? AND status = 'active'", [userId], (err, stores) => {
    if (err) {
      console.error("Search stores error:", err);
      return res.status(500).json({ error: "Database error" });
    }

    if (stores.length === 0) {
      return res.json({
        success: true,
        results: []
      });
    }

    const storeIds = stores.map(store => store.id);
    const searchQuery = `%${query}%`;

    const searchSql = `
      SELECT DISTINCT
        customer_name,
        customer_phone
      FROM sales
      WHERE store_id IN (?)
        AND (customer_name LIKE ? OR customer_phone LIKE ?)
        AND customer_name IS NOT NULL
        AND customer_name != ''
      LIMIT 10
    `;

    db.query(searchSql, [storeIds, searchQuery, searchQuery], (err, results) => {
      if (err) {
        console.error("Search customers error:", err);
        return res.status(500).json({ error: "Search failed" });
      }

      res.json({
        success: true,
        results
      });
    });
  });
});

// Get seller's products (simple version)
app.get("/api/seller/products", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ error: "Authentication required" });
  }

  const userId = req.session.user.id;
  const userRole = req.session.user.role;
  
  // Only allow sellers and bosses
  if (userRole !== 'seller' && userRole !== 'boss') {
    return res.status(403).json({ error: "Unauthorized access" });
  }

  const { storeId, search } = req.query;

  // Get stores for this seller
  db.query("SELECT id FROM stores WHERE seller_id = ? AND status = 'active'", [userId], (err, stores) => {
    if (err) {
      console.error("Products stores error:", err);
      return res.status(500).json({ error: "Database error" });
    }

    if (stores.length === 0) {
      return res.json({
        success: true,
        products: []
      });
    }

    const storeIds = stores.map(store => store.id);
    
    // Build WHERE conditions
    let whereConditions = ["p.store_id IN (?)"];
    let queryParams = [storeIds];
    
    if (storeId && storeId !== "all") {
      whereConditions.push("p.store_id = ?");
      queryParams.push(storeId);
    }
    
    if (search) {
      whereConditions.push("(p.name LIKE ? OR p.product_code LIKE ?)");
      queryParams.push(`%${search}%`, `%${search}%`);
    }
    
    const whereClause = whereConditions.length > 0 ? `WHERE ${whereConditions.join(" AND ")}` : "";
    
    // Get products
    const query = `
      SELECT 
        p.*,
        s.name as store_name,
        s.code as store_code
      FROM products p
      LEFT JOIN stores s ON p.store_id = s.id
      ${whereClause}
      ORDER BY p.name ASC
    `;
    
    db.query(query, queryParams, (err, products) => {
      if (err) {
        console.error("Products query error:", err);
        return res.status(500).json({ error: "Failed to fetch products" });
      }
      
      res.json({
        success: true,
        products: products
      });
    });
  });
});

// Get seller's stores (already exists)
app.get("/api/seller/my-stores", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ error: "Authentication required" });
  }

  const userId = req.session.user.id;
  
  db.query(
    "SELECT id, name, code, address, phone, status FROM stores WHERE seller_id = ? AND status = 'active' ORDER BY name",
    [userId],
    (err, results) => {
      if (err) {
        console.error("Stores error:", err);
        return res.status(500).json({ error: "Failed to load stores" });
      }
      
      res.json({
        success: true,
        stores: results
      });
    }
  );
});

// ======================
// SUPER ADMIN DASHBOINTS
// ======================

// Get super admin dashboard data
app.post("/api/superadmin/dashboard", (req, res) => {
  // Check if user is authenticated
  if (!req.session.user) {
    return res.status(401).json({ 
      success: false,
      error: "Authentication required" 
    });
  }

  const userId = req.session.user.id;
  const userRole = req.session.user.role;

  // Only allow super admins to access this endpoint
  if (userRole !== 'superadmin') {
    return res.status(403).json({ 
      success: false,
      error: "Unauthorized access. Super Admin role required." 
    });
  }

  // Get today's date
  const today = new Date().toISOString().split('T')[0];

  // Get system-wide statistics
  const systemStatsQuery = `
    SELECT 
      (SELECT COUNT(*) FROM users WHERE role = 'boss') as total_bosses,
      (SELECT COUNT(*) FROM users WHERE role = 'seller') as total_sellers,
      (SELECT COUNT(*) FROM users WHERE role = 'admin') as total_admins,
      (SELECT COUNT(*) FROM stores) as total_stores,
      (SELECT COUNT(*) FROM sales) as total_sales,
      (SELECT COALESCE(SUM(total_amount), 0) FROM sales WHERE payment_status = 'paid') as total_revenue,
      (SELECT COUNT(*) FROM products) as total_products,
      (SELECT COUNT(*) FROM users WHERE status = 'active') as active_users,
      (SELECT COUNT(*) FROM users WHERE status = 'inactive') as inactive_users
  `;

  // Get recent bosses (last 7 days)
  const recentBossesQuery = `
    SELECT 
      id,
      username,
      email,
      phone,
      role,
      profile_image,
      created_at,
      status
    FROM users 
    WHERE role = 'boss' 
    AND created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY)
    ORDER BY created_at DESC 
    LIMIT 5
  `;

  // Get system performance metrics
  const performanceQuery = `
    SELECT 
      (SELECT COUNT(*) FROM sales WHERE DATE(created_at) = ?) as today_sales,
      (SELECT COALESCE(SUM(total_amount), 0) FROM sales WHERE DATE(created_at) = ? AND payment_status = 'paid') as today_revenue,
      (SELECT COUNT(*) FROM users WHERE DATE(created_at) = ?) as today_registrations,
      (SELECT COUNT(*) FROM stores WHERE DATE(created_at) = ?) as today_stores
  `;

  // Get top performing bosses by revenue
  const topBossesQuery = `
    SELECT 
      u.id,
      u.username,
      u.role,
      u.email,
      COUNT(sa.id) as total_sales,
      COALESCE(SUM(CASE WHEN sa.payment_status = 'paid' THEN sa.total_amount ELSE 0 END), 0) as total_revenue,
      COUNT(DISTINCT st.id) as store_count
    FROM users u
    LEFT JOIN stores st ON u.id = st.boss_id
    LEFT JOIN sales sa ON st.id = sa.store_id
    WHERE u.role = 'boss'
    GROUP BY u.id, u.username, u.role, u.email
    ORDER BY total_revenue DESC
    LIMIT 5
  `;

  // Get recent system activities (sales, registrations, etc.)
  const recentActivitiesQuery = `
    (SELECT 
      'sale' as type,
      s.id,
      s.total_amount,
      s.customer_name,
      s.created_at,
      st.name as store_name,
      u.username as boss_name,
      NULL as user_name
    FROM sales s
    JOIN stores st ON s.store_id = st.id
    JOIN users u ON st.boss_id = u.id
    ORDER BY s.created_at DESC 
    LIMIT 5)
    
    UNION ALL
    
    (SELECT 
      'registration' as type,
      u.id,
      NULL as total_amount,
      NULL as customer_name,
      u.created_at,
      NULL as store_name,
      NULL as boss_name,
      u.username as user_name
    FROM users u
    WHERE u.role IN ('boss', 'seller')
    ORDER BY u.created_at DESC 
    LIMIT 5)
    
    ORDER BY created_at DESC 
    LIMIT 10
  `;

  // Get monthly revenue trend for chart
  const monthlyRevenueQuery = `
    SELECT 
      DATE_FORMAT(created_at, '%Y-%m') as month,
      COALESCE(SUM(CASE WHEN payment_status = 'paid' THEN total_amount ELSE 0 END), 0) as revenue,
      COUNT(*) as sales_count
    FROM sales 
    WHERE created_at >= DATE_SUB(NOW(), INTERVAL 6 MONTH)
    GROUP BY DATE_FORMAT(created_at, '%Y-%m')
    ORDER BY month DESC
    LIMIT 6
  `;

  // Execute all queries in parallel
  Promise.all([
    new Promise((resolve, reject) => {
      db.query(systemStatsQuery, (err, results) => {
        if (err) reject(err);
        else resolve(results[0]);
      });
    }),
    new Promise((resolve, reject) => {
      db.query(recentBossesQuery, (err, results) => {
        if (err) reject(err);
        else resolve(results);
      });
    }),
    new Promise((resolve, reject) => {
      db.query(performanceQuery, [today, today, today, today], (err, results) => {
        if (err) reject(err);
        else resolve(results[0]);
      });
    }),
    new Promise((resolve, reject) => {
      db.query(topBossesQuery, (err, results) => {
        if (err) reject(err);
        else resolve(results);
      });
    }),
    new Promise((resolve, reject) => {
      db.query(recentActivitiesQuery, (err, results) => {
        if (err) reject(err);
        else resolve(results);
      });
    }),
    new Promise((resolve, reject) => {
      db.query(monthlyRevenueQuery, (err, results) => {
        if (err) reject(err);
        else resolve(results);
      });
    })
  ])
  .then(([systemStats, recentBosses, performance, topBosses, recentActivities, monthlyRevenue]) => {
    // Get user registration trend
    const registrationTrendQuery = `
      SELECT 
        DATE_FORMAT(created_at, '%Y-%m') as month,
        SUM(CASE WHEN role = 'boss' THEN 1 ELSE 0 END) as boss_registrations,
        SUM(CASE WHEN role = 'seller' THEN 1 ELSE 0 END) as seller_registrations,
        COUNT(*) as total_registrations
      FROM users 
      WHERE role IN ('boss', 'seller')
        AND created_at >= DATE_SUB(NOW(), INTERVAL 6 MONTH)
      GROUP BY DATE_FORMAT(created_at, '%Y-%m')
      ORDER BY month DESC
      LIMIT 6
    `;

    db.query(registrationTrendQuery, (err, registrationTrend) => {
      if (err) {
        console.error("Registration trend error:", err);
        registrationTrend = [];
      }

      res.json({
        success: true,
        userInfo: {
          id: req.session.user.id,
          username: req.session.user.username,
          email: req.session.user.email,
          role: req.session.user.role,
          profile_image: req.session.user.profile_image
        },
        statistics: {
          system: {
            totalBosses: systemStats.total_bosses || 0,
            totalSellers: systemStats.total_sellers || 0,
            totalAdmins: systemStats.total_admins || 0,
            totalStores: systemStats.total_stores || 0,
            totalProducts: systemStats.total_products || 0,
            activeUsers: systemStats.active_users || 0,
            inactiveUsers: systemStats.inactive_users || 0
          },
          performance: {
            totalSales: systemStats.total_sales || 0,
            totalRevenue: systemStats.total_revenue || 0,
            todaySales: performance.today_sales || 0,
            todayRevenue: performance.today_revenue || 0,
            todayRegistrations: performance.today_registrations || 0,
            todayStores: performance.today_stores || 0
          }
        },
        recentBosses: recentBosses || [],
        topBosses: topBosses || [],
        recentActivities: recentActivities || [],
        monthlyRevenue: monthlyRevenue || [],
        registrationTrend: registrationTrend || [],
        lastUpdated: new Date().toISOString()
      });
    });
  })
  .catch(err => {
    console.error("Super Admin dashboard error:", err);
    res.status(500).json({ 
      success: false,
      error: "Failed to fetch dashboard data" 
    });
  });
});

// Get system health status
app.get("/api/superadmin/system-health", (req, res) => {
  if (!req.session.user || req.session.user.role !== 'superadmin') {
    return res.status(403).json({ error: "Unauthorized access" });
  }

  const healthChecks = {
    database: true,
    api: true,
    fileSystem: true,
    memoryUsage: process.memoryUsage(),
    uptime: process.uptime(),
    timestamp: new Date().toISOString()
  };

  // Check database connection
  db.query('SELECT 1', (err) => {
    if (err) {
      healthChecks.database = false;
      healthChecks.databaseError = err.message;
    }

    res.json({
      success: true,
      health: healthChecks,
      status: healthChecks.database && healthChecks.api && healthChecks.fileSystem ? 'healthy' : 'degraded'
    });
  });
});

// Get platform settings
app.get("/api/superadmin/settings", (req, res) => {
  if (!req.session.user || req.session.user.role !== 'superadmin') {
    return res.status(403).json({ error: "Unauthorized access" });
  }

  // This would typically come from a settings table
  const platformSettings = {
    platform: {
      name: "StockMaster",
      version: "1.0.0",
      maintenanceMode: false,
      registrationEnabled: true,
      maxBosses: null,
      commissionRate: 0.05, // 5% platform commission
      currency: "RWF",
      timezone: "Africa/Kigali"
    },
    features: {
      multiStore: true,
      inventoryManagement: true,
      salesTracking: true,
      reports: true,
      notifications: true,
      apiAccess: false
    },
    limits: {
      maxStoresPerBoss: 10,
      maxSellersPerStore: 5,
      maxProductsPerStore: 1000,
      maxFileSize: 5 * 1024 * 1024, // 5MB
      sessionTimeout: 24 * 60 * 60 // 24 hours in seconds
    }
  };
  res.json({
    success: true,
    settings: platformSettings
  });
});

// ======================
// SUPERADMIN USER ENDPOINTS
// ======================

// SuperAdmin: Get all users with pagination and filters
app.get("/api/superadmin/users", (req, res) => {
  const {
    page = 1,
    limit = 10,
    search = '',
    role = '',
    status = '',
    district_id = ''
  } = req.query;

  const offset = (page - 1) * limit;
  
  // Build WHERE clause
  let whereClause = "WHERE 1=1";
  const params = [];
  
  if (search) {
    whereClause += " AND (u.username LIKE ? OR u.email LIKE ? OR u.phone LIKE ?)";
    const searchTerm = `%${search}%`;
    params.push(searchTerm, searchTerm, searchTerm);
  }
  
  if (role) {
    whereClause += " AND u.role = ?";
    params.push(role);
  }
  
  if (status) {
    whereClause += " AND u.status = ?";
    params.push(status);
  }
  
  if (district_id) {
    whereClause += " AND u.district_id = ?";
    params.push(district_id);
  }

  // Count query
  const countQuery = `
    SELECT COUNT(*) as total 
    FROM users u
    ${whereClause}
  `;

  // Data query
  const dataQuery = `
    SELECT 
      u.id,
      u.username,
      u.email,
      u.phone,
      u.role,
      u.status,
      u.bio,
      u.profile_image,
      u.created_at,
      u.updated_at,
      l.district_name,
      l.id as district_id,
      b.username as boss_name,
      b.id as boss_id
    FROM users u
    LEFT JOIN locations l ON u.district_id = l.id
    LEFT JOIN users b ON u.boss_id = b.id
    ${whereClause}
    ORDER BY u.created_at DESC
    LIMIT ? OFFSET ?
  `;

  // First get total count
  db.query(countQuery, params, (countErr, countResult) => {
    if (countErr) {
      console.error("Count error:", countErr);
      return res.status(500).json({ 
        error: "Database error",
        details: countErr.message 
      });
    }

    const total = countResult[0].total;
    const totalPages = Math.ceil(total / limit);

    // Then get paginated data
    db.query(dataQuery, [...params, parseInt(limit), parseInt(offset)], (err, results) => {
      if (err) {
        console.error("Query error:", err);
        return res.status(500).json({ 
          error: "Database error",
          details: err.message 
        });
      }

      res.json({
        success: true,
        data: results,
        pagination: {
          page: parseInt(page),
          limit: parseInt(limit),
          total,
          totalPages
        }
      });
    });
  });
});

// SuperAdmin: Get single user by ID
app.get("/api/superadmin/users/:id", (req, res) => {
  const { id } = req.params;

  const query = `
    SELECT 
      u.id,
      u.username,
      u.email,
      u.phone,
      u.role,
      u.status,
      u.bio,
      u.district_id,
      u.boss_id,
      u.profile_image,
      u.created_at,
      u.updated_at,
      l.district_name,
      b.username as boss_name
    FROM users u
    LEFT JOIN locations l ON u.district_id = l.id
    LEFT JOIN users b ON u.boss_id = b.id
    WHERE u.id = ?
  `;

  db.query(query, [id], (err, results) => {
    if (err) {
      console.error("User query error:", err);
      return res.status(500).json({ 
        error: "Database error",
        details: err.message 
      });
    }
    
    if (results.length === 0) {
      return res.status(404).json({ 
        error: "User not found" 
      });
    }
    
    res.json({
      success: true,
      data: results[0]
    });
  });
});

// SuperAdmin: Update user details
app.put("/api/superadmin/users/:id", (req, res) => {
  const { id } = req.params;
  const {
    username,
    email,
    phone,
    role,
    district_id,
    bio,
    status,
    boss_id
  } = req.body;

  // Validate required fields
  if (!username || !email || !role) {
    return res.status(400).json({ 
      error: "Username, email, and role are required" 
    });
  }

  // Check if email exists for other users
  db.query(
    "SELECT id FROM users WHERE email = ? AND id != ?",
    [email, id],
    (checkErr, checkResults) => {
      if (checkErr) {
        console.error("Email check error:", checkErr);
        return res.status(500).json({ error: "Database error" });
      }

      if (checkResults.length > 0) {
        return res.status(400).json({ error: "Email already exists" });
      }

      const query = `
        UPDATE users SET
          username = ?,
          email = ?,
          phone = ?,
          role = ?,
          district_id = ?,
          bio = ?,
          status = ?,
          boss_id = ?,
          updated_at = NOW()
        WHERE id = ?
      `;

      const values = [
        username, 
        email, 
        phone || null, 
        role, 
        district_id || null, 
        bio || null, 
        status || 'active',
        boss_id || null,
        id
      ];

      db.query(query, values, (err, result) => {
        if (err) {
          console.error("Update error:", err);
          return res.status(500).json({ error: "Failed to update user" });
        }

        if (result.affectedRows === 0) {
          return res.status(404).json({ error: "User not found" });
        }

        res.json({ 
          success: true,
          message: "User updated successfully" 
        });
      });
    }
  );
});

// SuperAdmin: Update user status only
app.patch("/api/superadmin/users/:id/status", (req, res) => {
  const { id } = req.params;
  const { status } = req.body;

  if (!['active', 'inactive', 'suspended', 'deleted'].includes(status)) {
    return res.status(400).json({ error: "Invalid status value" });
  }

  const query = `
    UPDATE users 
    SET status = ?, updated_at = NOW() 
    WHERE id = ?
  `;

  db.query(query, [status, id], (err, result) => {
    if (err) {
      console.error("Status update error:", err);
      return res.status(500).json({ error: "Failed to update status" });
    }

    if (result.affectedRows === 0) {
      return res.status(404).json({ error: "User not found" });
    }

    res.json({ 
      success: true,
      message: `User status updated to ${status}` 
    });
  });
});

// SuperAdmin: Reset user password
app.post("/api/superadmin/users/:id/reset-password", async (req, res) => {
  const { id } = req.params;
  const { newPassword } = req.body;

  if (!newPassword || newPassword.length < 6) {
    return res.status(400).json({ 
      error: "Password must be at least 6 characters" 
    });
  }

  try {
    const hashedPassword = await bcrypt.hash(newPassword, 10);

    const query = `
      UPDATE users 
      SET password = ?, updated_at = NOW() 
      WHERE id = ?
    `;

    db.query(query, [hashedPassword, id], (err, result) => {
      if (err) {
        console.error("Password reset error:", err);
        return res.status(500).json({ error: "Failed to reset password" });
      }

      if (result.affectedRows === 0) {
        return res.status(404).json({ error: "User not found" });
      }

      res.json({ 
        success: true,
        message: "Password reset successfully" 
      });
    });
  } catch (error) {
    console.error("Password hash error:", error);
    res.status(500).json({ error: "Failed to reset password" });
  }
});

// Get all bosses for dropdown
app.get("/api/superadmin/bosses", (req, res) => {
  const query = `
    SELECT id, username, email, role 
    FROM users 
    WHERE status = 'active' 
      AND (role = 'boss' OR role = 'admin')
    ORDER BY username
  `;

  db.query(query, (err, results) => {
    if (err) {
      console.error("Bosses query error:", err);
      return res.status(500).json({ error: "Database error" });
    }
    
    res.json({ 
      success: true,
      data: results 
    });
  });
});

// Get locations
app.get("/api/locations", (req, res) => {
  db.query(
    "SELECT id, district_name FROM locations WHERE status = 'active' ORDER BY district_name",
    (err, results) => {
      if (err) {
        console.error("Locations error:", err);
        return res.status(500).json({ error: "Database error" });
      }
      
      res.json({ 
        success: true,
        data: results 
      });
    }
  );
});

// ----------- START SERVER -----------
const port = process.env.PORT || 5000;
app.listen(port, () => console.log(`Server running on port ${port}`));