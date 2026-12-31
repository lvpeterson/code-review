<?php
use App\Http\Controllers\PostController;
use Illuminate\Support\Facades\Route;

Route::delete('/posts/{id}', [PostController::class, 'destroy'])->middleware('auth:api');
