<?php

declare(strict_types=1);

namespace GlpiPlugin\Secretguard;

use ProfileRight;
use Session;

final class Access
{
    public const VIEW = 'plugin_secretguard_view';
    public const CSV = 'plugin_secretguard_export';

    private function __construct(
        public readonly bool $admin,
        public readonly bool $export,
        public readonly array $entities,
    ) {}

    public static function level(int $profile): int
    {
        $rights = ProfileRight::getProfileRights($profile, [self::VIEW, self::CSV]);
        if (!((int) ($rights[self::VIEW] ?? 0) & READ)) {
            return 0;
        }
        return ((int) ($rights[self::CSV] ?? 0) & READ) ? 2 : 1;
    }

    public static function current(): ?self
    {
        if (!Session::getLoginUserID()) {
            return null;
        }
        $profile = (int) ($_SESSION['glpiactiveprofile']['id'] ?? 0);
        $ids = [];
        foreach (Session::getActiveEntities() as $entity) {
            $id = EntityScope::id($entity);
            if ($id === null) {
                return null;
            }
            $ids[$id] = $id;
        }
        if (!$ids || !$profile) {
            return null;
        }
        $admin = Session::haveRight('config', UPDATE) && Session::canViewAllEntities();
        $level = $admin ? 2 : self::level($profile);
        return $level ? new self($admin, $level === 2, array_values($ids)) : null;
    }

    public function restrict(array $where): array
    {
        if (!$this->admin) {
            $where[] = ['entities_id' => $this->entities];
        }
        return $where;
    }

    public function profiles(): bool
    {
        return $this->admin && Session::haveRight('profile', UPDATE);
    }

    public function save(array $post): bool
    {
        global $DB;
        $id = EntityScope::id($post['profile_id'] ?? null);
        $level = $post['level'] ?? null;
        if (!$this->profiles() || !$id || !in_array($level, ['0','1','2'], true)) {
            return false;
        }
        foreach ($DB->request(['FROM' => 'glpi_profiles', 'WHERE' => ['id' => $id, 'interface' => 'central']]) as $row) {
            ProfileRight::updateProfileRights($id, [
                self::VIEW => $level === '0' ? 0 : READ,
                self::CSV => $level === '2' ? READ : 0,
            ]);
            return self::level($id) === (int) $level;
        }
        return false;
    }
}
