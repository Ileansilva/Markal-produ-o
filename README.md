# Markal — teste online com Supabase

Esta pasta contém uma versão de teste da interface Markal ligada ao Supabase. O banco usa autenticação e estado compartilhado. O primeiro usuário Encarregado é configurado manualmente; depois ele cria os acessos de funcionários pela tela **Usuários e setores**.

## Banco de teste criado

- Projeto Supabase: `markal-producao-teste`
- Região: São Paulo (`sa-east-1`)
- Custo consultado ao criar: US$ 0/mês
- URL e chave publishable estão em `markal-config.js`. A chave é própria para navegador; os dados estão sob políticas RLS.
- A função segura `supabase/functions/markal-create-user/index.ts` cria contas após confirmar que quem chamou é Encarregado.
- Nunca coloque `service_role`, `sb_secret_...`, senha ou PIN neste repositório.

## Primeiro acesso do Encarregado

Como o Supabase Auth exige um identificador, a conta usa um e-mail interno gerado a partir do nome (`joao-silva@markal.test` para “João Silva”). O funcionário não precisa saber esse endereço: a tela pede somente nome e senha. Crie a primeira conta do Encarregado em **Supabase → Authentication → Users → Add user**, usando o e-mail interno correspondente ao nome, e depois associe o usuário no SQL Editor:

```sql
insert into public.markal_profiles (user_id, sector, full_name, email)
select id, 'Encarregado', 'João Silva', email
from auth.users
where email = 'joao-silva@markal.test';
```

O Encarregado entra com nome e senha. Na aba **Usuários e setores**, cadastra cada funcionário com nome, senha inicial e setor. O sistema gera o identificador interno, cria a conta e o vínculo juntos pela função segura do Supabase. A senha deve ter pelo menos 10 caracteres. Cada nome precisa ser único; para nomes iguais, inclua outro sobrenome.

O sistema mostra o nome do funcionário conectado junto ao setor, e a aba do Encarregado lista os funcionários por setor. Cada conta fica vinculada a um único setor. A tela de login não oferece cadastro aberto.

## Publicar o teste pelo GitHub Pages

1. Crie um repositório **público** no GitHub e envie o conteúdo desta pasta para a raiz da branch `main`.
2. Em **Settings → Pages**, selecione **GitHub Actions** como fonte.
3. O fluxo em `.github/workflows/deploy-pages.yml` publica a interface automaticamente após o envio.
4. Abra a URL apresentada em **Settings → Pages**.

GitHub Pages serve apenas a interface estática. Supabase mantém a autenticação e o banco online. A chave `sb_publishable_...` não é senha; a proteção dos dados depende das políticas RLS instaladas no Supabase.

## Limite deste teste

Esta versão guarda a lista de ordens em um estado compartilhado para facilitar a avaliação do fluxo. Usuários de teste com perfil atribuído podem alterar esse estado. Use somente dados fictícios. Antes de uso na produção, cada transição precisa ser validada no banco por setor, e não somente pela interface.

`server.py` e `iniciar_markal.bat` são a versão local anterior com SQLite. A interface deste teste usa Supabase e não usa o login PIN local.
