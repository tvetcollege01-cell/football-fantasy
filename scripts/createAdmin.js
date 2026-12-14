require('dotenv').config();

const readline = require('readline-sync');
const bcrypt = require('bcryptjs');
const pool = require('../src/db');

async function createAdmin() {
    try {
        const existing = await pool.query(
            'SELECT COUNT(*) FROM admin_users'
        );

        if (Number(existing.rows[0].count) > 0) {
            console.log('An administrator already exists.');
            console.log('First-admin setup is closed.');
            return;
        }

        const username = readline.question('Admin username: ').trim();

        if (!username) {
            console.log('Username cannot be empty.');
            return;
        }

        const password = readline.question(
            'Create password (hidden): ',
            { hideEchoBack: true }
        );

        if (password.length < 12) {
            console.log('Password must be at least 12 characters.');
            return;
        }

        const confirm = readline.question(
            'Confirm password (hidden): ',
            { hideEchoBack: true }
        );

        if (password !== confirm) {
            console.log('Passwords do not match.');
            return;
        }

        const hash = await bcrypt.hash(password, 12);

        await pool.query(
            `INSERT INTO admin_users (username, password_hash)
             VALUES ($1, $2)`,
            [username, hash]
        );

        console.log('Administrator created successfully.');

    } catch (error) {
        console.error('Setup failed:', error.message);
    } finally {
        await pool.end();
    }
}

createAdmin();
