# SecretGuard 0.4.0 · plano de validação

## Painel e integração

- [x] Secção SecretGuard na barra lateral, visão geral e histórico.
- [x] Indicadores clicáveis, evolução diária e distribuição percentual por regra.
- [x] Filtros de período, origem, resultado e regra. Gravidade indicativa por regra.
- [x] Testes de cálculo, estados vazios e permissões simuladas.
- [ ] Validar no GLPI do laboratório com sessão nova e perfis restritos, incluindo acesso direto e mudança de entidade.
- [ ] Verificar tema escuro, menus horizontal e vertical, filtros e paginação com mais de 25 eventos.
- [ ] Confirmar 21 mascaradas e 3 só auditadas se os eventos ainda estiverem no período e não houver outras operações.
- [ ] Validar contagens perto da meia-noite UTC, modo Protect e confirmação de Audit.
- [ ] Confirmar notificações com o GreenMail local e dados fictícios.
- [ ] Rever traduções, acessibilidade, regras de gravidade e retenção.
- [ ] Validar instalação limpa e atualização, CI, documentação e pacote com public/css/dashboard.scss e src/Dashboard.php.

## Fase 2 · validação local

- [x] Implementar auditoria temporária, políticas, cobertura, contador diário, retenção opcional e CSV filtrado.
- [ ] Verificar atualização sem perder eventos e registo da tarefa SecretguardRetention no GLPI.
- [ ] Testar expiração aos 15 minutos com dados fictícios e confirmar proteção numa nova gravação.
- [ ] Conferir operações limpas, várias regras na mesma operação e anexos acima do limite.
- [ ] Validar permissões de Políticas e CSV, filtros, conteúdo e datas UTC com mais de uma página.
- [ ] Testar retenção numa cópia descartável. Manter a eliminação desligada durante a validação inicial.
- [ ] Confirmar que o pacote inclui templates/policy.php, public/css/dashboard.scss e as novas classes.

## Fase 3 · perfis e entidades

- [x] Implementar consulta e CSV por perfil, com entidades ativas e histórico antigo reservado à administração global.
- [ ] Validar no GLPI dois perfis sem gestão global e duas entidades distintas com dados fictícios.
- [ ] Confirmar totais e CSV após mudança de entidade, seleção recursiva, raiz 0 e revogação.
- [ ] Testar acesso direto a Políticas, POST e exportação sem permissões.
- [ ] Confirmar contagem global preservada e retenção dos contadores por entidade.

## Avaliação comercial antes de definir preços

- [ ] Pesquisar o catálogo GLPI, GitHub, integradores e ferramentas DLP para helpdesks. Guardar URLs e datas de consulta.
- [ ] Distinguir concorrentes diretos de alternativas. Comparar versão GLPI, âmbito, deteção pré-gravação, histórico, anexos, privacidade e suporte.
- [ ] Verificar preços públicos, impostos, moeda, descontos e unidade de cobrança. Identificar preços sob consulta sem inventar valores.
- [ ] Entrevistar administradores GLPI e MSPs. Validar o problema, o orçamento e a disposição para pagar com pilotos.
- [ ] Estimar custos de suporte, manutenção, compatibilidade e distribuição. Rever GPLv3+ e condições do catálogo.
- [ ] Comparar modelos por instalação e MSP, oferta gratuita e suporte pago. Decidir preços e métricas de revisão com base nos resultados.
