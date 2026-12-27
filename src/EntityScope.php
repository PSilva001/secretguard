<?php

declare(strict_types=1);

namespace GlpiPlugin\Secretguard;

use CommonDBTM;

final class EntityScope
{
    public static function id(mixed $value): ?int
    {
        if (!is_int($value) && !is_string($value)) {
            return null;
        }
        $id = (int) $value;
        return $id >= 0 && $id <= 4294967295 && (string) $id === (string) $value ? $id : null;
    }

    // Pre-write attribution. Never guess from the current user's session.
    public static function resolve(CommonDBTM $item): ?int
    {
        global $DB;
        try {
            $input = $item->input;
            $stored = $item->fields ?? [];
            $type = $item->getType();
            if ($type === 'NotImportedEmail') {
                return null;
            }
            if (in_array($type, ['Ticket', 'Document', 'Problem', 'Change'], true)) {
                if (isset($stored['id']) && (int) $stored['id'] > 0) {
                    $old = self::id($stored['entities_id'] ?? null);
                    return array_key_exists('entities_id', $input) && self::id($input['entities_id']) !== $old ? null : $old;
                }
                return self::id($input['entities_id'] ?? null);
            }
            $task = $type === 'TicketTask';
            $keys = $task ? ['tickets_id'] : ['itemtype', 'items_id'];
            foreach ($keys as $key) {
                if (isset($stored[$key]) && array_key_exists($key, $input)
                    && (string) $stored[$key] !== (string) $input[$key]) {
                    return null;
                }
            }
            $values = $input + $stored;
            $parent = $task ? 'Ticket' : ($values['itemtype'] ?? '');
            $table = ['Ticket' => 'glpi_tickets', 'Problem' => 'glpi_problems', 'Change' => 'glpi_changes'][$parent] ?? null;
            $id = self::id($values[$task ? 'tickets_id' : 'items_id'] ?? null);
            if ($table && $id) {
                foreach ($DB->request(['SELECT' => ['entities_id'], 'FROM' => $table, 'WHERE' => ['id' => $id]]) as $row) {
                    return self::id($row['entities_id']);
                }
            }
        } catch (\Throwable) {
            // Attribution failure must not interrupt masking.
        }
        return null;
    }
}
