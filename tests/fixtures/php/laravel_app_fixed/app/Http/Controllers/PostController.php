<?php
namespace App\Http\Controllers;

use App\Models\Post;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Gate;


class PostController extends Controller
{
    public function index()
    {
        return view('posts.index');
    }
    public function show(Post $post)
    {
        return $post;
    }
    public function store(Request $request)
    {
        Post::create($request->only('title'));
        return redirect('/posts');
    }
    public function destroy($id)
    {
        Post::findOrFail($id)->delete();
        return redirect('/posts');
    }

}
