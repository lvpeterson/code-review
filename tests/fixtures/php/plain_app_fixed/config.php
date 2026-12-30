<?php
// Settings of the sample shop. The web root is public/.
define('DB_HOST', getenv('SHOP_DB_HOST'));
define('DB_USER', getenv('SHOP_DB_USER'));
define('DB_PASSWORD', getenv('SHOP_DB_PASSWORD'));
define('STOCK_API', 'https://stock.a.example/v1');
define('UPLOAD_DIR', __DIR__ . '/public/uploads');
define('MANUAL_DIR', __DIR__ . '/manuals');
