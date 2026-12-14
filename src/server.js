const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
require('dotenv').config();

const pool = require('./db');
const adminAuthRoutes = require('./routes/adminAuth');
const adminRoutes = require('./routes/admin');
const telegramAuthRoutes = require('./routes/telegramAuth');

const app = express();

app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors());
app.use(express.json());

app.use('/api/admin', adminAuthRoutes);
app.use('/api/admin', adminRoutes);
app.use('/api/telegram', telegramAuthRoutes);

app.use(express.static('public'));

app.get('/api/health', async (req, res) => {
    try {
        const result = await pool.query('SELECT NOW() AS database_time');
        res.json({
            status: 'success',
            database: 'connected',
            time: result.rows[0].database_time
        });
    } catch (error) {
        console.error('DATABASE ERROR:', error.message);
        res.status(500).json({
            status: 'error',
            message: 'Database connection failed'
        });
    }
});

app.get('/', (req, res) => {
    res.json({
        message: 'Football Fantasy API is running!',
        status: 'success'
    });
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, '0.0.0.0', () => {
    console.log(`Football Fantasy API running on port ${PORT}`);
});
