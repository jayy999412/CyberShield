import {test,expect} from '@playwright/test'
test('protected route and local setup prompt',async({page})=>{
 await page.goto('/incidents')
 await expect(page.getByRole('button',{name:'Sign in'})).toBeVisible()
 await expect(page.getByText('Incident Management')).toHaveCount(0)
 await page.getByText('First run setup').click()
 await expect(page.getByLabel('Local setup code')).toHaveAttribute('type','password')
})
