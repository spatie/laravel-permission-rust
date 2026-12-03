<?php

use Illuminate\Config\Repository;
use Illuminate\Cache\CacheServiceProvider;
use Illuminate\Database\DatabaseServiceProvider;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Filesystem\FilesystemServiceProvider;
use Illuminate\Foundation\Application;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Facade;
use Illuminate\Support\Facades\Schema;
use Spatie\Permission\Models\Permission;
use Spatie\Permission\Models\Role;
use Spatie\Permission\PermissionRegistrar;
use Spatie\Permission\PermissionServiceProvider;
use Spatie\Permission\Traits\HasRoles;

require __DIR__.'/vendor/autoload.php';

Carbon::setTestNow('2026-12-03 12:00:00');

class User extends Model
{
    use HasRoles;

    public $timestamps = false;

    protected $guarded = [];

    protected string $guard_name = 'web';
}

[$script, $action, $database, $teams] = $argv;
$teams = $teams === '1';
$app = new Application(__DIR__);
$app->instance('config', new Repository([
    'app' => ['key' => 'base64:'.base64_encode(str_repeat('x', 32))],
    'database' => ['default' => 'sqlite', 'connections' => ['sqlite' => [
        'driver' => 'sqlite', 'database' => $database, 'foreign_key_constraints' => true,
    ]]],
    'cache' => ['default' => 'array', 'stores' => ['array' => ['driver' => 'array']]],
    'auth' => ['defaults' => ['guard' => 'web'], 'guards' => [
        'web' => ['driver' => 'session', 'provider' => 'users'],
        'api' => ['driver' => 'session', 'provider' => 'users'],
    ], 'providers' => ['users' => ['driver' => 'eloquent', 'model' => User::class]]],
    'permission' => require __DIR__.'/vendor/spatie/laravel-permission/config/permission.php',
]));
$app['config']->set('permission.teams', $teams);
Facade::setFacadeApplication($app);
$app->register(DatabaseServiceProvider::class);
$app->register(CacheServiceProvider::class);
$app->register(FilesystemServiceProvider::class);
$app->register(PermissionServiceProvider::class);
$app->boot();
setPermissionsTeamId($teams ? 17 : null);

function check(bool $condition, string $message): void
{
    if (! $condition) {
        throw new RuntimeException($message);
    }
}

if (in_array($action, ['seed', 'seed-existing'], true)) {
    if ($action === 'seed') {
        $migration = require __DIR__.'/vendor/spatie/laravel-permission/database/migrations/create_permission_tables.php.stub';
        $migration->up();
    }
    Schema::create('users', function ($table) {
        $table->id();
    });
    $user = User::create(['id' => 1]);
    $writer = Role::create(['name' => 'php writer', 'guard_name' => 'web']);
    $edit = Permission::create(['name' => 'php edit', 'guard_name' => 'web']);
    $direct = Permission::create(['name' => 'php direct', 'guard_name' => 'web']);
    $writer->givePermissionTo($edit);
    $user->assignRole($writer);
    $user->givePermissionTo($direct);
    $apiPermission = Permission::create(['name' => 'php direct', 'guard_name' => 'api']);
    $api = Role::create(['name' => 'api writer', 'guard_name' => 'api']);
    $api->givePermissionTo($apiPermission);
    $user->roles()->attach($api->id, $teams ? ['team_id' => 17] : []);
    $user->permissions()->attach($apiPermission->id, $teams ? ['team_id' => 17] : []);
    if ($teams) {
        $global = Role::create(['name' => 'global', 'guard_name' => 'web', 'team_id' => null]);
        $user->assignRole($global);
        setPermissionsTeamId(29);
        $user->unsetRelations()->givePermissionTo($direct);
        setPermissionsTeamId(17);
    }
    check($user->unsetRelations()->hasPermissionTo('php edit'), 'PHP seed must authorize inherited permission');
    echo "PHP seeded roles, permissions and pivots (teams=".(int) $teams.")\n";
    exit;
}

if ($action === 'verify') {
    app(PermissionRegistrar::class)->forgetCachedPermissions();
    $user = User::findOrFail(1);
    check($user->hasRole('rust writer'), 'PHP must see the Rust role assignment');
    check($user->hasPermissionTo('rust edit'), 'PHP must see Rust role inheritance');
    check($user->hasDirectPermission('rust direct'), 'PHP must see the Rust direct permission');
    check(! $user->hasRole('php writer'), 'PHP must see Rust role revocation');
    check(! $user->hasDirectPermission('php direct'), 'PHP must see Rust direct revocation');
    check($user->hasRole('api writer', 'api'), 'Rust sync must preserve the API guard');
    check($user->hasDirectPermission(Permission::findByName('php direct', 'api')), 'Rust sync must preserve direct API grants');
    if ($teams) {
        check(Role::findByName('rust global', 'web')->team_id === null, 'Rust global roles must use NULL');
        check($user->hasRole('rust global'), 'PHP must see the global role assigned in team 17');
        setPermissionsTeamId(29);
        $user->unsetRelations();
        check($user->hasDirectPermission('php direct'), 'Rust sync must preserve team 29');
        check(! $user->hasRole('rust writer'), 'Rust assignment must not leak into team 29');
    }
    echo "PHP verified Rust grants, revocations, guard and team isolation (teams=".(int) $teams.")\n";
    exit;
}

throw new RuntimeException("Unknown action {$action}");
