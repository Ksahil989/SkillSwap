-- SkillSwap database setup.
-- Creates tables for profiles, exchange proposals, and community requests,
-- then inserts sample users for development and testing.
-- Database Initialization Schema


-- Store user details, skills offered/wanted, category, and account creation time.
CREATE TABLE users (
  id SERIAL PRIMARY KEY,
  name VARCHAR(100) NOT NULL,
  email VARCHAR(150) UNIQUE,
  bio TEXT,
  skills_offered TEXT[] NOT NULL,
  skills_wanted TEXT[] NOT NULL,
  category VARCHAR(50) DEFAULT 'Tech',
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Track skill-exchange offers, sender/receiver, message, and proposal status.
CREATE TABLE proposals (
  id SERIAL PRIMARY KEY,
  sender_id INT REFERENCES users(id) ON DELETE CASCADE,
  receiver_id INT REFERENCES users(id) ON DELETE CASCADE,
  message TEXT NOT NULL,
  status VARCHAR(20) DEFAULT 'PENDING', -- PENDING, ACCEPTED, REJECTED
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Store requests posted to the community board and the skills involved.
CREATE TABLE community_requests (
  id SERIAL PRIMARY KEY,
  user_id INT REFERENCES users(id) ON DELETE CASCADE,
  title VARCHAR(150) NOT NULL,
  description TEXT NOT NULL,
  skills_offered TEXT[] NOT NULL,
  skills_wanted TEXT[] NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Insert example profiles so the application has starter data.
INSERT INTO users (name, bio, skills_offered, skills_wanted, category)
VALUES 
('Sofia Chen', 'Senior Data Scientist', ARRAY['Python', 'Machine Learning', 'Data Analysis'], ARRAY['React', 'UI Design'], 'Tech'),
('Marcus Vance', 'Music Producer & Teacher', ARRAY['Guitar', 'Audio Editing'], ARRAY['CSS', 'Spanish'], 'Music'),
('Elena Rostova', 'Polyglot & Linguist', ARRAY['Spanish', 'French', 'Russian'], ARRAY['Python', 'Digital Marketing'], 'Languages'); 