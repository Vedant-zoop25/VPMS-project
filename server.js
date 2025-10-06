const express = require('express');
const cors = require('cors');
require('dotenv').config(); 
const { createClient } = require('@supabase/supabase-js');

const app = express();
const PORT = process.env.PORT || 3001;

// Middleware setup
app.use(cors());
app.use(express.json());

// SUPABASE CLIENT INITIALIZATION

const supabaseUrl = process.env.SUPABASE_URL;
const supabaseAnonKey = process.env.SUPABASE_ANON_KEY;
const supabaseServiceKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

// Verify environment variables (check your .env file if this fails)
if (!supabaseUrl || !supabaseAnonKey || !supabaseServiceKey) {
    console.error("FATAL ERROR: Supabase environment variables are missing.");
    console.error("Please check your .env file for SUPABASE_URL, SUPABASE_ANON_KEY, and SUPABASE_SERVICE_ROLE_KEY.");
    process.exit(1); 
}

// Supabase Client (Used for public data fetching)
const supabase = createClient(supabaseUrl, supabaseAnonKey);
// Supabase Admin Client (Used for token verification and profile management, bypasses RLS)
const supabaseAdmin = createClient(supabaseUrl, supabaseServiceKey);


// AUTH MIDDLEWARE DEFINITION 

/**
 * Verifies the JWT token using the Admin key, extracts the userId, fetches the role, and attaches them to req.
 */
const authMiddleware = async (req, res, next) => {
    const token = req.headers.authorization?.split(' ')[1];
    if (!token) {
        return res.status(401).json({ error: 'Authentication failed: No token provided.' });
    }

    try {
        // Use Admin client to bypass RLS for token verification
        const { data: { user }, error: authError } = await supabaseAdmin.auth.getUser(token);
        
        if (authError || !user) {
            return res.status(401).json({ error: 'Authentication failed: Invalid token.' });
        }

        const userId = user.id;
        req.userId = userId; 

        // Fetch user role from the custom user_profile table
        const { data: profile } = await supabaseAdmin
            .from('user_profile')
            .select('role')
            .eq('id', userId)
            .single();
        
        req.userRole = profile ? profile.role : 'user';

        next();
    } catch (e) {
        console.error("Token verification error:", e);
        return res.status(401).json({ error: 'Authentication failed: Token verification failed.' });
    }
};

/**
 * Ensures the authenticated user has the 'admin' role. Must run after authMiddleware.
 */
const adminMiddleware = (req, res, next) => {
    if (req.userRole !== 'admin') {
        return res.status(403).json({ error: 'Access denied: Admin role required.' });
    }
    next();
};

app.post('/api/user/ensure-profile', authMiddleware, async (req, res) => {
    const userId = req.userId;

    try {
        // Check if profile exists
        const { data: profile } = await supabaseAdmin
            .from('user_profile') 
            .select('id')
            .eq('id', userId)
            .single();

        // If profile is missing, create it.
        if (!profile) {
            console.log(`Profile missing for user ${userId}. Creating new profile...`);
            
            const { error: insertError } = await supabaseAdmin
                .from('user_profile')
                .insert([{ 
                    id: userId, 
                    role: 'user'
                }]);

            if (insertError) {
                console.error('Failed to create new user profile:', insertError);
                return res.status(500).json({ error: 'Failed to create user profile on server.' });
            }
        }
        
        res.status(200).json({ success: true, message: 'User profile confirmed/created.' });

    } catch (e) {
        console.error('Server error in ensure-profile:', e);
        res.status(500).json({ error: 'Internal server error during profile check.' });
    }
});

//Fetches the verified role
app.get('/api/user/role', authMiddleware, (req, res) => {
    res.json({ role: req.userRole });
}); 

// CORE APPLICATION ROUTES (Standard User Functionality)

// Booking a reservation
app.post('/api/reservations', authMiddleware, async (req, res) => {
    const user_id = req.userId; 
    const { slotId, startTime, endTime } = req.body; 

    if (!slotId || !startTime || !endTime) {
        return res.status(400).json({ error: 'Missing reservation details.' });
    }
    
    try {
        const { data, error } = await supabaseAdmin 
            .from('reservations')
            .insert([{ 
                user_id: user_id, 
                slot_id: slotId, 
                start_time: startTime, 
                end_time: endTime     
            }])
            .select('*');

        if (error) {
            console.error('Supabase error during reservation insert:', error);
            return res.status(500).json({ error: error.message }); 
        }

        res.status(201).json({ success: true, reservation: data[0] });

    } catch (e) {
        console.error('Server error during reservation:', e);
        res.status(500).json({ error: 'Internal server error during booking.' });
    }
});

// Fetch ALL user reservations history
app.get('/api/reservations/history', authMiddleware, async (req, res) => {
    const user_id = req.userId;
    
    try {
        const { data, error } = await supabaseAdmin
            .from('reservations')
            .select(`
                id, 
                start_time, 
                end_time, 
                slots (slot_number, type, lots (name)) 
            `)
            .eq('user_id', user_id)
            .order('start_time', { ascending: false }); 

        if (error) {
            console.error('Supabase error fetching reservations:', error);
            return res.status(500).json({ error: error.message });
        }
        
        const formattedReservations = data.map(r => ({
            id: r.id,
            startTime: r.start_time,
            endTime: r.end_time,
            slots: r.slots, 
        }));

        res.json(formattedReservations);

    } catch (e) {
        console.error('Server error fetching reservations:', e);
        res.status(500).json({ error: 'Internal server error while fetching reservations.' });
    }
});


// Fetch active slots 
app.get('/api/slots', async (req, res) => {
    try {
        const { data, error } = await supabase.from('slots')
            .select(`
                id, 
                slot_number, 
                type, 
                is_active, 
                lot_id, 
                lots (name) 
            `)
            .eq('is_active', true); 

        if (error) {
            console.error('Supabase error fetching active slots:', error);
            return res.status(500).json({ error: error.message });
        }
        
        const formattedSlots = data.map(slot => ({
            id: slot.id,
            slot_number: slot.slot_number, 
            type: slot.type, 
            is_active: slot.is_active, 
            lotId: slot.lot_id, 
            lotName: slot.lots ? slot.lots.name : 'Unknown Lot' 
        }));

        return res.json(formattedSlots); 

    } catch (e) {
        console.error('Server error fetching slots:', e);
        return res.status(500).json({ error: 'Internal server error while fetching slots.' });
    }
});

// Delete Reservation
app.delete('/api/reservations/:id', authMiddleware, async (req, res) => {
    const reservationId = req.params.id;
    const userId = req.userId;

    try {
        const { error, count } = await supabaseAdmin
            .from('reservations')
            .delete({ count: 'exact' }) 
            .eq('id', reservationId)
            .eq('user_id', userId);

        if (error) {
            console.error('Supabase error during reservation deletion:', error);
            return res.status(500).json({ error: 'Failed to delete reservation on server.' });
        }

        if (count === 0) {
              return res.status(404).json({ error: 'Reservation not found or you do not have permission to cancel it.' });
        }

        res.status(204).send(); 

    } catch (e) {
        console.error('Server error during cancellation:', e);
        res.status(500).json({ error: 'Internal server error during cancellation.' });
    }
});

// API to view ALL active/occupied parking spots
app.get('/api/occupancy', authMiddleware, async (req, res) => {
    
    try {
        const now = new Date().toISOString(); 

        const { data, error } = await supabaseAdmin
            .from('reservations')
            .select(`
                id,
                start_time,
                end_time,
                slots (slot_number, lots (name)),
                user_profile (full_name) 
            `)
            .lte('start_time', now) 
            .gte('end_time', now)   
            .order('end_time', { ascending: true }); 

        if (error) throw error;

        const formattedOccupancy = data.map(r => ({
            reservationId: r.id,
            slotNumber: r.slots?.slot_number,
            lotName: r.slots?.lots?.name,
            startTime: r.start_time,
            endTime: r.end_time,
            userName: r.user_profile?.full_name || 'N/A'
        }));

        res.json(formattedOccupancy);

    } catch (error) {
        console.error('Error fetching occupancy data:', error);
        res.status(500).json({ error: 'Failed to fetch parking occupancy.' });
    }
});

// ADMIN MANAGEMENT ROUTES

// GET all Lots
app.get('/api/lots', authMiddleware, adminMiddleware, async (req, res) => {
    try {
        const { data, error } = await supabaseAdmin
            .from('lots')
            .select('id, name, location, is_active')
            .order('name', { ascending: true });

        if (error) throw error;
        res.json(data);
    } catch (error) {
        console.error('Error fetching parking lots:', error);
        res.status(500).json({ error: 'Failed to fetch parking lots.' });
    }
});

// POST a new Lot
app.post('/api/lots', authMiddleware, adminMiddleware, async (req, res) => {
    const { name, location } = req.body;
    if (!name || !location) {
        return res.status(400).json({ error: 'Lot name and location are required.' });
    }
    
    try {
        const { data, error } = await supabaseAdmin
            .from('lots')
            .insert([{ name, location, is_active: true }])
            .select('*');

        if (error) throw error;
        res.status(201).json(data[0]);

    } catch (error) {
        console.error('Error creating new lot:', error);
        res.status(500).json({ error: 'Failed to create new parking lot.' });
    }
});


//POST a new Slot (Admin only)
app.post('/api/slots', authMiddleware, adminMiddleware, async (req, res) => {
    const { slotNumber, type, lotId } = req.body;
    if (!slotNumber || !type || !lotId) {
        return res.status(400).json({ error: 'Slot number, type, and lot ID are required.' });
    }
    
    try {
        console.log(`Attempting to insert slot: { slot_number: ${slotNumber}, type: ${type}, lot_id: ${lotId} }`);

        const { data, error } = await supabaseAdmin
            .from('slots')
            // The slot_number, type, and lot_id are provided by the client. The 'id' column MUST be autogenerated by Supabase.
            .insert([{ slot_number: slotNumber, type, lot_id: lotId, is_active: true }])
            .select('*');

        if (error) throw error;
        res.status(201).json(data[0]);

    } catch (error) {
        // The error you saw is logged here:
        console.error('Error creating new slot:', error);
        res.status(500).json({ error: 'Failed to create new parking slot.' });
    }
});

// PUT to update a Slot (Admin only)
app.put('/api/slots/:id', authMiddleware, adminMiddleware, async (req, res) => {
    const slotId = req.params.id;
    const { slotNumber, type, lotId } = req.body;
    if (!slotNumber || !type || !lotId) {
        return res.status(400).json({ error: 'Slot number, type, and lot ID are required for update.' });
    }
    
    try {
        const { data, error } = await supabaseAdmin
            .from('slots')
            .update({ slot_number: slotNumber, type, lot_id: lotId })
            .eq('id', slotId)
            .select('*');

        if (error) throw error;
        if (data.length === 0) {
            return res.status(404).json({ error: 'Slot not found.' });
        }
        res.json(data[0]);

    } catch (error) {
        console.error(`Error updating slot ${slotId}:`, error);
        res.status(500).json({ error: 'Failed to update parking slot.' });
    }
});

// DELETE a Slot (Admin only)
app.delete('/api/slots/:id', authMiddleware, adminMiddleware, async (req, res) => {
    const slotId = req.params.id;
    
    try {
        const { error, count } = await supabaseAdmin
            .from('slots')
            .delete({ count: 'exact' })
            .eq('id', slotId);

        if (error) throw error;
        if (count === 0) {
             return res.status(404).json({ error: 'Slot not found.' });
        }
        res.status(204).send(); 

    } catch (error) {
        console.error(`Error deleting slot ${slotId}:`, error);
        res.status(500).json({ error: 'Failed to delete parking slot.' });
    }
});

// PUT to toggle Slot active status (Admin only)
app.put('/api/slots/:id/toggle', authMiddleware, adminMiddleware, async (req, res) => {
    const slotId = req.params.id;
    
    try {
        // 1. Get current status
        const { data: currentSlot, error: fetchError } = await supabaseAdmin
            .from('slots')
            .select('is_active')
            .eq('id', slotId)
            .single();

        if (fetchError || !currentSlot) throw fetchError || new Error('Slot not found.');
        
        const newStatus = !currentSlot.is_active;

        // 2. Update status
        const { data: updatedSlot, error: updateError } = await supabaseAdmin
            .from('slots')
            .update({ is_active: newStatus })
            .eq('id', slotId)
            .select('*');

        if (updateError) throw updateError;
        res.json(updatedSlot[0]);

    } catch (error) {
        console.error(`Error toggling status for slot ${slotId}:`, error);
        res.status(500).json({ error: 'Failed to toggle slot status.' });
    }
});

// PUT to toggle Lot active status (Admin only)
app.put('/api/lots/:id/toggle', authMiddleware, adminMiddleware, async (req, res) => {
    const lotId = req.params.id;
    
    try {
        // 1. Get current status
        const { data: currentLot, error: fetchError } = await supabaseAdmin
            .from('lots')
            .select('is_active')
            .eq('id', lotId)
            .single();

        if (fetchError || !currentLot) throw fetchError || new Error('Lot not found.');
        
        const newStatus = !currentLot.is_active;

        // 2. Update status
        const { data: updatedLot, error: updateError } = await supabaseAdmin
            .from('lots')
            .update({ is_active: newStatus })
            .eq('id', lotId)
            .select('*');

        if (updateError) throw updateError;
        res.json(updatedLot[0]);

    } catch (error) {
        console.error(`Error toggling status for lot ${lotId}:`, error);
        res.status(500).json({ error: 'Failed to toggle lot status.' });
    }
});

app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
});
