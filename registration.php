<?php
$name = $email = $password = $confirm_password = '';
$errors = [];
$success_message = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Sanitize and validate input
    $name = trim($_POST['name'] ?? '');
    $email = trim($_POST['email'] ?? '');
    $password = $_POST['password'] ?? '';
    $confirm_password = $_POST['confirm_password'] ?? '';

    if (empty($name)) {
        $errors['name'] = 'Name is required.';
    } elseif (strlen($name) < 2) {
        $errors['name'] = 'Name must be at least 2 characters long.';
    }

    if (empty($email)) {
        $errors['email'] = 'Email is required.';
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $errors['email'] = 'Please enter a valid email address.';
    }

    if (empty($password)) {
        $errors['password'] = 'Password is required.';
    } elseif (strlen($password) < 8) {
        $errors['password'] = 'Password must be at least 8 characters long.';
    } elseif (!preg_match('/[A-Z]/', $password)) {
        $errors['password'] = 'Password must contain at least one uppercase letter.';
    } elseif (!preg_match('/[a-z]/', $password)) {
        $errors['password'] = 'Password must contain at least one lowercase letter.';
    } elseif (!preg_match('/[0-9]/', $password)) {
        $errors['password'] = 'Password must contain at least one digit.';
    } elseif (!preg_match('/[\W_]/', $password)) {
        $errors['password'] = 'Password must contain at least one special character.';
    }

    if ($password !== $confirm_password) {
        $errors['confirm_password'] = 'Passwords do not match.';
    }

    if (empty($errors)) {
        $json_file = 'users.json';

        if (!file_exists($json_file)) {
            // Create empty array if file doesn't exist
            $users = [];
        } else {
            $json_content = file_get_contents($json_file);
            if ($json_content === false) {
                $errors['general'] = 'Error reading user data. Please try again later.';
            } else {
                $users = json_decode($json_content, true);
                if (json_last_error() !== JSON_ERROR_NONE) {
                    $errors['general'] = 'Error decoding user data. Please try again later.';
                }
            }
        }

        if (empty($errors)) {
            $hashed_password = password_hash($password, PASSWORD_DEFAULT);

            foreach ($users as $user) {
                if ($user['email'] === $email) {
                    $errors['email'] = 'Email already registered.';
                    break;
                }
            }

            if (empty($errors)) {
                $new_user = [
                    'name' => $name,
                    'email' => $email,
                    'password' => $hashed_password,
                    'registered_at' => date('Y-m-d H:i:s')
                ];

                $users[] = $new_user;

                $json_data = json_encode($users, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);

                if (file_put_contents($json_file, $json_data) === false) {
                    $errors['general'] = 'Error saving user data. Please try again later.';
                } else {
                    $success_message = 'Registration successful! You can now log in.';
                }
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>User Registration</title>
    <style>
        body { font-family: Arial, sans-serif; max-width: 500px; margin: 50px auto; padding: 20px; }
        .form-group { margin-bottom: 15px; }
        label { display: block; margin-bottom: 5px; font-weight: bold; }
        input[type="text"], input[type="email"], input[type="password"] {
            width: 100%; padding: 8px; border: 1px solid #ccc; border-radius: 4px;
        }
        .error { color: red; font-size: 0.9em; margin-top: 5px; }
        .success { color: green; font-weight: bold; background-color: #e6f7e6; padding: 10px; border-radius: 4px; margin-bottom: 20px; }
        button { padding: 10px 20px; background-color: #007BFF; color: white; border: none; border-radius: 4px; cursor: pointer; }
        button:hover { background-color: #0056b3; }
    </style>
</head>
<body>
    <h2>User Registration</h2>

    <?php if (!empty($success_message)): ?>
        <div class="success"><?php echo htmlspecialchars($success_message); ?></div>
    <?php endif; ?>

    <?php if (!empty($errors['general'])): ?>
        <div class="error"><?php echo htmlspecialchars($errors['general']); ?></div>
    <?php endif; ?>

    <form method="POST" action="<?php echo htmlspecialchars($_SERVER['PHP_SELF']); ?>">
        <div class="form-group">
            <label for="name">Full Name:</label>
            <input type="text" id="name" name="name" value="<?php echo htmlspecialchars($name); ?>">
            <?php if (!empty($errors['name'])): ?>
                <div class="error"><?php echo htmlspecialchars($errors['name']); ?></div>
            <?php endif; ?>
        </div>

        <div class="form-group">
            <label for="email">Email Address:</label>
            <input type="email" id="email" name="email" value="<?php echo htmlspecialchars($email); ?>">
            <?php if (!empty($errors['email'])): ?>
                <div class="error"><?php echo htmlspecialchars($errors['email']); ?></div>
            <?php endif; ?>
        </div>

        <div class="form-group">
            <label for="password">Password:</label>
            <input type="password" id="password" name="password">
            <?php if (!empty($errors['password'])): ?>
                <div class="error"><?php echo htmlspecialchars($errors['password']); ?></div>
            <?php endif; ?>
        </div>

        <div class="form-group">
            <label for="confirm_password">Confirm Password:</label>
            <input type="password" id="confirm_password" name="confirm_password">
            <?php if (!empty($errors['confirm_password'])): ?>
                <div class="error"><?php echo htmlspecialchars($errors['confirm_password']); ?></div>
            <?php endif; ?>
        </div>

        <button type="submit">Register</button>
    </form>
</body>
</html>